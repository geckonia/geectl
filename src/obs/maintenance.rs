use super::DevelGuardBypass;
use super::DryRun;
use super::FACTORY_PROJECT;
use super::MaintainedInstance;
use super::MaintenanceBranchOptions;
use super::MaintenanceBranchResult;
use super::MaintenanceIncidentResult;
use super::ObsClient;
use super::branch::{BranchPostOutcome, BranchTargetProbe, clean_result_name};
use super::common::map_maintenance_permission_denied;
use super::find_element_tag;
use super::parse_status_code;
use super::parse_status_ok;
use super::sle::{attribute_type_missing, parse_project_attribute};
use super::tag_attr;
use super::tag_has_duplicate_attr;
use super::valid_attribute_name;
use super::valid_entity_refs;
use super::validate_search_term;
use crate::auth::snapshot_env;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::{
    is_home_project, is_maintained_product, is_patchinfo_project, is_plausible_devel_target,
    valid_obs_name,
};
use crate::url::build_url;
use crate::xml::xml_descendant_spans;
use crate::xml::xml_has_duplicate_descendant;
use crate::xml::xml_root_element;
use crate::xml::xml_unescape;

/// Refuse a write into a maintained product: the target project
/// is a released product or a maintenance project. The name
/// predicate (`is_maintained_product`) is only a pre-filter: a
/// name it matches is refused without a server read, and a `home:`
/// project is never a maintained product. Any other name is checked
/// against the server's maintenance attribute
/// (`maintenance_project_for`): a project any maintenance project
/// maintains is refused, whatever its name — a name guess misses
/// maintained products whose names match neither the `:Update`
/// suffix nor the `openSUSE:Maintenance` namespace. The route is
/// `maintenance maintenance-branch` plus a maintenance incident
/// request, never a direct write. `operation` names the refused
/// leaf (`commit`, `upload-file`, `copy-package`,
/// `branch-package`, `maintenance-branch`, `branch create`,
/// `detach-branch`, `copy-project`, `set-devel-project`,
/// `link-package`, `repair-link`, `set-link-rev`,
/// `set-link-rev-project`, `link-to-branch`).
///
/// When the lookup cannot run, a live write fails closed —
/// the Gitea composites write to OBS after the guard, and a
/// git-backed push would land while OBS is unreachable — and
/// in dry-run a lookup that cannot run records an unverified
/// marker in the plan and falls back to the name.
pub(crate) fn refuse_maintained_product_target(
    client: &ObsClient,
    project: &str,
    operation: &str,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    if is_maintained_product(project) {
        // A maintenance-project write would bypass the incident process;
        // an `:Update` write would land in a released product.
        let reason =
            if project == "openSUSE:Maintenance" || project.starts_with("openSUSE:Maintenance:") {
                "the write would bypass the maintenance incident process"
            } else {
                "the write would land in a released product"
            };
        return Err(GeectlError::new(
            ErrorKind::MaintainedProductWrite,
            format!("refusing to {operation} into maintained product {project}: {reason}"),
        ));
    }
    if is_home_project(project) {
        return Ok(());
    }
    // Any other name: the server's maintenance attribute decides.
    match client.maintenance_project_for(project) {
        Ok(Some(maintainer)) => Err(GeectlError::new(
            ErrorKind::MaintainedProductWrite,
            format!(
                "refusing to {operation} into maintained product {project}: it is maintained by {maintainer}"
            ),
        )),
        Ok(None) => Ok(()),
        // In dry-run the guard is a preview, but the preview must
        // not promise a write the live path would refuse: a lookup
        // that cannot run records the gap in the plan, so the plan
        // names the check it did not run.
        Err(_) if dry_run.enabled() => {
            dry_run.note(&format!(
                "unverified: could not check whether {project} is a maintained product (maintenance lookup failed); live may refuse this write"
            ));
            Ok(())
        }
        // A failed lookup fails closed, including on the Gitea-fork route:
        // both Gitea composites write to OBS after the guard (the fork POST, the
        // target-project creation, the package creation), so a transient outage at
        // guard time that recovers before the POST would otherwise let an
        // attribute-maintained target through.
        Err(err) => Err(err),
    }
}

/// Require a patchinfo project for a server-mediated maintenance command: the patchinfo
/// leaves apply to maintenance incident projects (`openSUSE:Maintenance:<id>`) and to
/// PTF projects (`PTF:<bug>`) — PTFs use patchinfo too. Either shape passes without the
/// maintained-product refusal; direct source writes stay refused. An `:Update` project
/// or the bare `openSUSE:Maintenance` project keeps the maintained-product refusal; any
/// other project is out of scope for the leaf.
pub(crate) fn require_patchinfo_project(
    client: &ObsClient,
    project: &str,
    operation: &str,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    if is_patchinfo_project(project) {
        return Ok(());
    }
    refuse_maintained_product_target(client, project, operation, dry_run)?;
    Err(GeectlError::new(
        ErrorKind::InvalidInput,
        format!(
            "{operation} applies only to a maintenance incident project (openSUSE:Maintenance:<id>) or a PTF project (PTF:<bug>), not {project:?}"
        ),
    ))
}

/// True when `name` is a patchinfo package: the server names it
/// `patchinfo` or `_patchinfo`, exactly. A longer name that merely
/// starts with either (`patchinfo-foo`) is a different package, not
/// the patchinfo — counting it would refuse a create with a spurious
/// AlreadyExists or re-create the wrong package under `--force`.
fn is_patchinfo_package(name: &str) -> bool {
    name == "_patchinfo" || name == "patchinfo"
}

/// The patchinfo packages among `packages`, in listing order.
fn patchinfo_matches(packages: &[String]) -> Vec<String> {
    packages
        .iter()
        .filter(|name| is_patchinfo_package(name))
        .cloned()
        .collect()
}

/// Judge a patchinfo create/update POST body: only a
/// `<status code="ok">` document proves the server ran it. A
/// non-ok status document is the server refusing, so nothing
/// landed and no creation is proven from it. A body that is
/// not a status document at all proves neither landing nor
/// refusal, so the error carries may-have-applied. `what`
/// names the operation in the error; `may_have` names the
/// uncertain outcome.
fn require_patchinfo_status_ok(body: &str, what: &str, may_have: &str) -> Result<(), GeectlError> {
    match parse_status_code(body).as_deref() {
        Some("ok") => Ok(()),
        Some(_) => {
            let preview = crate::debug::format_body_preview(body);
            let received = if preview.is_empty() {
                "<empty response>"
            } else {
                preview.as_str()
            };
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS {what} response; received: {received}"),
            )
            .with_definitively_not_applied())
        }
        None => {
            let preview = crate::debug::format_body_preview(body);
            let received = if preview.is_empty() {
                "<empty response>"
            } else {
                preview.as_str()
            };
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS {what} response; {may_have}; received: {received}"),
            )
            .with_may_have_applied())
        }
    }
}

/// The opt-in variable for the devel-project write guard:
/// `GEECTL_GUARD_DEVEL_WRITES=1` in the real process
/// environment, else the loaded `.env` file: the real
/// environment wins over the same key in the file, like
/// `GEECTL_DEBUG`. Only the literal value `1` opts in, like
/// `GEECTL_DEBUG` and `GEECTL_DOTENV`.
///
/// The guard covers direct package writes into the package's
/// own devel project: `commit`, `upload-file`, `copy-package`
/// (including the cross-instance copy and `detach-branch`),
/// `delete-file`, `delete-package`, `delete-link`,
/// `set-package-meta`, `update-package-meta-from-spec`,
/// `undelete-package`, `set-devel-project`, `link-package`,
/// `branch-package` (explicit target only), `repair-link`,
/// `set-link-rev`, `aggregate-package`, `link-to-branch`, and
/// `maintainer-add`, `maintainer-delete` and `set-bugowner`
/// (package target only).
/// Project-scoped writes carry no package to resolve a devel
/// mapping from, so `set-project-meta` and `undelete-project`
/// are not covered.
pub(crate) const DEVEL_WRITE_GUARD_VAR: &str = "GEECTL_GUARD_DEVEL_WRITES";

/// Whether the value of the opt-in variable opts into the
/// devel-project write guard. Pure, for tests: the
/// real-environment read is in [`devel_write_guard_enabled`].
fn devel_write_guard_enabled_from(value: Option<&str>) -> bool {
    value == Some("1")
}

/// Whether the devel-project write guard is opted in, resolved
/// from the real process environment first, else the loaded
/// `.env` file ([`snapshot_env`]): a user opting in via `.env`
/// gets the guard, and a real-environment value wins over the
/// file. A set variable that is not valid UTF-8, or a malformed
/// `.env` file, is an error, never a silent opt-out.
pub(crate) fn devel_write_guard_enabled() -> Result<bool, GeectlError> {
    let snapshot = snapshot_env(&[DEVEL_WRITE_GUARD_VAR])?;
    Ok(devel_write_guard_enabled_from(
        snapshot.get(DEVEL_WRITE_GUARD_VAR).map(String::as_str),
    ))
}

/// Refuse a write into a devel project while the opt-in guard is
/// on: a Factory package records the target project and package
/// as its devel package, and the target is a plausible devel
/// target — the rule is to branch the package into the home
/// project first and iterate there. The record is read by the
/// target name first, and a record naming this exact pair
/// refuses; any other record (or none) falls to the reverse
/// lookup ([`ObsClient::factory_packages_developed_in`]),
/// because a renamed devel package carries a name no Factory
/// package carries, so the by-name read alone misses it — and
/// writing the Factory name into the devel project is a
/// different package, never refused on the renamed record. A
/// package no Factory package records as its devel has nothing
/// to protect, so it is allowed; a failed lookup is an error,
/// never a silent allow. `bypass` is the guard-bypass flag
/// ([`DevelGuardBypass::Bypass`]) — `--force` on most operations,
/// `--bypass-devel-guard` on delete-package, branch-package,
/// link-package, maintainer-add, maintainer-delete and
/// set-bugowner. The refusal runs before the
/// dry-run plan, like the maintained-product refusal, so the plan
/// refuses a write the live path would refuse. `operation` names
/// the refused leaf (`commit`, `upload-file`, `copy-package`,
/// `delete-file`, `delete-package`, `delete-link`,
/// `set-package-meta`, `update-package-meta-from-spec`,
/// `undelete-package`, `detach-branch`, `set-devel-project`,
/// `link-package`, `branch-package`, `repair-link`,
/// `set-link-rev`, `aggregate-package`, `link-to-branch`,
/// `maintainer-add`, `maintainer-delete`, `set-bugowner`).
///
/// The cheap checks run first: a bypassed write, and a target
/// that cannot be a devel project, never read the environment
/// ([`snapshot_env`]) or the Factory record — the per-call
/// environment snapshot and the devel lookup run only where the
/// target can be a devel project.
pub(crate) fn refuse_devel_project_target(
    client: &ObsClient,
    project: &str,
    package: &str,
    operation: &str,
    bypass: DevelGuardBypass,
) -> Result<(), GeectlError> {
    // A bypassed write, and a target that cannot be a devel
    // project, never reach the environment or the network: the
    // guard opt-in is resolved only for a plausible devel target.
    if bypass.bypasses() || !is_plausible_devel_target(project) {
        return Ok(());
    }
    if !devel_write_guard_enabled()? {
        return Ok(());
    }
    let refusal = || {
        // The bypass flag differs per operation: the leaves
        // that split server force from the guard bypass take
        // --bypass-devel-guard; every other operation still
        // bypasses with --force.
        let bypass_flag = if matches!(
            operation,
            "delete-package"
                | "branch-package"
                | "link-package"
                | "maintainer-add"
                | "maintainer-delete"
                | "set-bugowner"
        ) {
            "--bypass-devel-guard"
        } else {
            "--force"
        };
        Err(GeectlError::new(
            ErrorKind::DevelProjectWrite,
            format!(
                "refusing to {operation} into devel project {project} for package {package}: branch the package into your home project first, or pass {bypass_flag}"
            ),
        ))
    };
    if let Some(record) = client.devel_project(FACTORY_PROJECT, package)?
        && record.project.as_str() == project
        && record.package.as_str() == package
    {
        return refusal();
    }
    // No exact record under the target name: a renamed devel
    // package is recorded under its Factory name, so the
    // reverse lookup decides. Any Factory dependent refuses.
    if client
        .factory_packages_developed_in(project, package, true)?
        .is_empty()
    {
        Ok(())
    } else {
        refusal()
    }
}

/// Refuse deleting a package that is the devel package of another
/// package: the devel link lives on the dependent package's meta
/// (`devel project package` in the dependent), so the guard searches
/// for packages naming `project`/`package` as their devel package
/// and refuses while any exist, naming them sorted. Deleting the
/// devel package breaks the dependent's link to it, and the way
/// out is to move the devel link first with change_devel (source =
/// the new devel project, target = the package). `force` does not
/// bypass it: the server's weak-dependency guard is bypassed by
/// `force=1`, so this guard is what stands between a forced delete
/// and a broken dependent leaf. A failed search is an error, never
/// a silent allow.
pub(crate) fn refuse_delete_of_devel_package(
    client: &ObsClient,
    project: &str,
    package: &str,
) -> Result<(), GeectlError> {
    let mut dependents: Vec<String> = client
        .search_packages_by_devel_package(project, package)?
        .into_iter()
        .map(|match_| format!("{}/{}", match_.project, match_.name))
        .collect();
    dependents.sort();
    dependents.dedup();
    if dependents.is_empty() {
        return Ok(());
    }
    Err(GeectlError::new(
        ErrorKind::InvalidInput,
        format!(
            "refusing to delete {project}/{package}: it is the devel package of {}; move the devel link first with change_devel (source = the new devel project, target = the package)",
            dependents.join(", ")
        ),
    ))
}

/// The maintained instances in a dry-run branch report:
/// `<collection><package project package><devel project package/>?
/// <target project package/></package>...</collection>`, judged
/// as the collection root document with its package rows read
/// through the shared descendant walk: a package hidden in a
/// comment is not a row, and a nested package reads as the outer
/// row whole. None when the body is not a collection document,
/// or when a package element is malformed (a duplicate
/// attribute, missing source names, or no target). An empty
/// collection reads as an empty list, not None. The report's
/// target package carries the source project appended, colons
/// intact; the parser translates `:` to `_`, matching the live
/// branch name. A network name that is not a valid OBS name is
/// malformed, never stored: an invalid target would only fail
/// later, when reused.
pub(crate) fn parse_maintained_instances(body: &str) -> Option<Vec<MaintainedInstance>> {
    let root = xml_root_element(body, "collection")?;
    if tag_has_duplicate_attr(root.open_tag) {
        return None;
    }
    let inner = root.inner.unwrap_or_default();
    let spans = xml_descendant_spans(inner, "package").ok()?;
    let mut instances = Vec::new();
    for &(start, tag_end, close_start, _, self_closing) in &spans {
        let tag = &inner[start + 1 + "package".len()..tag_end - 1];
        if tag_has_duplicate_attr(tag) {
            return None;
        }
        let source_project = tag_attr(tag, "project")?;
        let source_package = tag_attr(tag, "package")?;
        if self_closing {
            // Self-closing: no children, so no target — malformed.
            return None;
        }
        let package_inner = &inner[tag_end..close_start];
        // Optional <devel project package/>: only when the package
        // has a devel package to copy newer sources from. A second
        // devel/target element reads first-wins: refuse. The count
        // and the read are the shared descendant walk's, so a
        // devel or target hidden in a comment neither counts nor
        // answers.
        let child_tag = |element: &str| -> Option<Option<String>> {
            let child_spans = xml_descendant_spans(package_inner, element).ok()?;
            // A nested second element is a duplicate too.
            if xml_has_duplicate_descendant(package_inner, element) != Some(false) {
                return None;
            }
            let Some(&(child_start, child_tag_end, _, _, _)) = child_spans.first() else {
                return Some(None);
            };
            let child_tag = &package_inner[child_start + 1 + element.len()..child_tag_end - 1];
            if tag_has_duplicate_attr(child_tag) {
                return None;
            }
            Some(Some(child_tag.to_string()))
        };
        let devel_tag = child_tag("devel")?;
        let target_tag = child_tag("target")??;
        let (devel_project, devel_package) = match &devel_tag {
            Some(devel_tag) => (
                Some(tag_attr(devel_tag, "project")?),
                Some(tag_attr(devel_tag, "package")?),
            ),
            None => (None, None),
        };
        let target_project = tag_attr(&target_tag, "project")?;
        // The report names the target package with the source project
        // appended, colons intact (`foo.openSUSE:Leap:15.6:Update`);
        // the live branch translates `:` to `_`, so the listing does
        // the same — otherwise it would report a package name that
        // never lands.
        let target_package = tag_attr(&target_tag, "package")?;
        // Every network name is validated before it is stored: an
        // invalid name from the server is a malformed report, not a
        // listing to hand back.
        if !valid_entity_refs(&source_project)
            || !valid_entity_refs(&source_package)
            || !valid_entity_refs(&target_project)
            || !valid_entity_refs(&target_package)
            || !devel_project.as_deref().is_none_or(valid_entity_refs)
            || !devel_package.as_deref().is_none_or(valid_entity_refs)
        {
            return None;
        }
        let source_project = xml_unescape(&source_project);
        let source_package = xml_unescape(&source_package);
        let target_project = xml_unescape(&target_project);
        let target_package = xml_unescape(&target_package).replace(':', "_");
        let devel_project = devel_project.map(|value| xml_unescape(&value));
        let devel_package = devel_package.map(|value| xml_unescape(&value));
        if !valid_obs_name(&source_project)
            || !valid_obs_name(&source_package)
            || !valid_obs_name(&target_project)
            || !valid_obs_name(&target_package)
            || !devel_project.as_deref().is_none_or(valid_obs_name)
            || !devel_package.as_deref().is_none_or(valid_obs_name)
        {
            return None;
        }
        instances.push(MaintainedInstance {
            source_project,
            source_package,
            devel_project,
            devel_package,
            target_project,
            target_package,
        });
    }
    Some(instances)
}

/// The `<data name="...">value</data>` rows of a status document,
/// as `(name, value)` in document order, through the shared
/// descendant walk inside the status root: a data element hidden
/// in a comment or CDATA section is not a row, and a nested data
/// element reads as the outer row whole. A nameless or
/// self-closing `<data>` element is skipped — the parsers
/// anticipate extensions, so an element they cannot read must
/// not abort the whole parse — but a duplicate attribute or a
/// truncated data element is malformed, never first-wins. None
/// when the body is not a status-ok document.
fn status_data_rows(body: &str) -> Option<Vec<(String, String)>> {
    if !parse_status_ok(body) {
        return None;
    }
    let root = xml_root_element(body, "status")?;
    let inner = root.inner.unwrap_or_default();
    let spans = xml_descendant_spans(inner, "data").ok()?;
    let mut rows = Vec::new();
    for &(start, tag_end, close_start, _, self_closing) in &spans {
        let tag = &inner[start + 1 + "data".len()..tag_end - 1];
        if tag_has_duplicate_attr(tag) {
            return None;
        }
        if self_closing {
            continue;
        }
        let Some(name) = tag_attr(tag, "name") else {
            continue;
        };
        rows.push((name, inner[tag_end..close_start].to_string()));
    }
    Some(rows)
}

/// The branch result in a `render_ok` branch response:
/// `<status code="ok"><data name="target_project">...</data>...`.
/// `target_project` is required; the rest is present only for a
/// single-package branch. None when the status is not ok or the
/// target project is missing. A nameless or self-closing `<data>`
/// element is skipped — the parser anticipates extensions, so an
/// element it cannot read must not abort the whole parse — and a
/// network name that is not a valid OBS name is malformed, never
/// stored.
pub(crate) fn parse_maintenance_branch_result(body: &str) -> Option<MaintenanceBranchResult> {
    let mut target_project = None;
    let mut target_package = None;
    let mut source_project = None;
    let mut source_package = None;
    for (name, value) in status_data_rows(body)? {
        // First non-empty row wins, like `status_data`; every
        // name is trimmed, entity-unescaped, and validated
        // before it is stored — a padded or encoded name failing
        // validation after the branch landed would invite a
        // duplicate on retry.
        let slot = match name.as_str() {
            "target_project" => &mut target_project,
            "target_package" => &mut target_package,
            "project" => &mut source_project,
            "package" => &mut source_package,
            _ => continue,
        };
        if slot.is_none() && !value.trim().is_empty() {
            *slot = Some(clean_result_name(value)?);
        }
    }
    let target_project = target_project?;
    Some(MaintenanceBranchResult {
        target_project,
        target_package,
        source_project,
        source_package,
    })
}

/// The create-incident result in a `render_ok` response:
/// `<status code="ok"><data name="targetproject">...</data></status>`.
/// `targetproject` is required. None when the status is not ok or
/// the incident project is missing. A nameless or self-closing
/// `<data>` element is skipped — the parser anticipates extensions,
/// so an element it cannot read must not abort the whole parse —
/// and a network name that is not a valid OBS name is malformed,
/// never stored.
pub(crate) fn parse_create_maintenance_incident_result(
    body: &str,
) -> Option<MaintenanceIncidentResult> {
    let mut target_project = None;
    for (name, value) in status_data_rows(body)? {
        // First non-empty row wins, like `status_data`. The
        // value is trimmed, entity-unescaped, and validated: a
        // padded or encoded name failing validation after the
        // server already created the incident would invite a
        // duplicate on retry.
        if target_project.is_none() && name.as_str() == "targetproject" && !value.trim().is_empty()
        {
            target_project = Some(clean_result_name(value)?);
        }
    }
    let target_project = target_project?;
    // The caller fills in `project` (the maintenance project the
    // incident was opened in); the parser only reads the incident
    // project from the response.
    Some(MaintenanceIncidentResult {
        project: String::new(),
        incident_project: target_project,
    })
}

/// The server's diagnosis for the one 404 the branch dry-run
/// answers with no maintained instances: `BranchPackage` raises
/// `NotFoundError` with exactly this message when the attribute
/// search finds nothing (`find_packages_to_branch`, OBS
/// `branch_package.rb`). The transport carries the server's
/// `<summary>` in the 404 error's context, so the match reads
/// that diagnosis. Any other 404 carries a different diagnosis —
/// `Package not found: ...` for a link target deleted after
/// instances were found, `Attribute Type NOPE:X does not exist`
/// for a nonexistent `--attribute` — and must fail closed, never
/// read as "no maintained instances".
pub(crate) const NO_MAINTAINED_INSTANCES_DIAGNOSIS: &str = "no packages found by search criteria";

/// True when `err` is the branch dry-run's no-match 404: the
/// server found no maintained instance. Any other error — a
/// differently-worded 404, a bare 404 with no diagnosis, a 410 —
/// is a failed lookup, never an empty list.
fn is_no_maintained_instances(err: &GeectlError) -> bool {
    // The transport maps both 404 and 410 to NotFound, so the
    // kind alone cannot tell them apart: only a 404 carrying the
    // no-match diagnosis is the empty answer, matched on the
    // typed status the transport recorded — never on the
    // message wording. A 410 (gone for good) carrying the same
    // words is a failed lookup.
    err.status() == Some(404) && err.context.contains(NO_MAINTAINED_INSTANCES_DIAGNOSIS)
}

impl<'a> ObsClient<'a> {
    /// List the maintained instances of `package`: the projects
    /// carrying `options`' attribute that the package exists in,
    /// with where a branch would land. This is the dry-run branch
    /// call (`POST /source?cmd=branch&dryrun=1`) — it reports, it
    /// does not branch. The update project attribute in `options`
    /// decides which update project the report branches from.
    /// Requires credentials; a 404 carrying the server's no-match
    /// diagnosis is the empty answer (no maintained instances),
    /// never an error; any other 404 — a link target deleted after
    /// instances were found, an unknown attribute — is an error,
    /// never an empty list; any other unexpected response is an
    /// error too.
    pub fn maintained_instances(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError> {
        if !valid_obs_name(package) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS package name: {package:?}"),
            ));
        }
        let url = build_url(
            &self.base,
            &["source"],
            &self.branch_query(package, options, true),
        );
        // Only the no-match 404 is the empty answer: the branch
        // command raises NotFoundError ("no packages found by
        // search criteria") when no maintained instance matches,
        // so an empty collection never comes back. A 404 raised
        // after instances were found — a deleted link target, an
        // unreadable one — or for an unknown attribute carries a
        // different diagnosis, and reading it as empty would let
        // the delete guards pass a package that is still shipped.
        // Any other failure still fails closed.
        let body = match self.http.post(&url, "", &self.credentials) {
            Ok(body) => body,
            Err(err) if is_no_maintained_instances(&err) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        parse_maintained_instances(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS branch dry-run response",
            )
        })
    }

    /// The update project `project` records in its
    /// `OBS:UpdateProject` attribute (`GET
    /// /source/<project>/_attribute/OBS:UpdateProject`), the
    /// typed proof a maintenance consumer checks before filing
    /// an incident against a derived update project: `Some`
    /// names the update project the server itself records, and
    /// `None` — the empty `<attributes/>` answer, or an
    /// instance with no `OBS:UpdateProject` attribute type at
    /// all — proves the project records none, so no incident
    /// target may be guessed from its name. Any other 404 is
    /// an unknown project and, like a duplicate, foreign,
    /// blank or non-project value, is an error, never `None`.
    /// Requires credentials.
    pub fn project_update_project(&self, project: &str) -> Result<Option<String>, GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        let url = build_url(
            &self.base,
            &["source", project, "_attribute", "OBS:UpdateProject"],
            &[],
        );
        let value = match self.http.get_with(&url, &self.credentials) {
            Ok(body) => parse_project_attribute(&body, project, "OBS", "UpdateProject")?,
            Err(err) if attribute_type_missing(&err, "OBS:UpdateProject") => None,
            Err(err) => return Err(err),
        };
        match value {
            None => Ok(None),
            Some(value) => {
                let update_project = value.trim();
                if !valid_obs_name(update_project) {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected OBS:UpdateProject response for {project}: value is not a project name: {value:?}"
                        ),
                    ));
                }
                Ok(Some(update_project.to_string()))
            }
        }
    }

    /// The Version of `package` in `project`, from the source
    /// revision (`GET /source/<project>/<package>?view=info`):
    /// the `version` attribute of the `<sourceinfo>` element —
    /// the same read `osc mbranch --version` makes per maintained
    /// instance. None when the server reports no version (the
    /// attribute absent, empty, or `unknown`): a package with no
    /// spec carries no version. A missing `<sourceinfo>` element
    /// is a server error, never a silent None; a 404 propagates —
    /// the caller listed the instance, so a vanished source is
    /// inconsistent state, not an absent version.
    pub fn source_version(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<String>, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let url = build_url(
            &self.base,
            &["source", project, package],
            &[("view", "info")],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let element = find_element_tag(&body, "sourceinfo")
            .filter(|element| !tag_has_duplicate_attr(element))
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!("unexpected OBS sourceinfo response for {project}/{package}"),
                )
            })?;
        Ok(match tag_attr(element, "version") {
            Some(version) if !version.is_empty() && version != "unknown" => Some(version),
            _ => None,
        })
    }

    /// Probe a maintenance branch target project: list its
    /// packages authenticated. Present when the listing holds
    /// `<package>` or a `<package>.*` instance (the live branch
    /// names its packages per maintained project); absent when
    /// the listing holds neither, or the project itself answers
    /// 404; unknown on any other failure. An auth failure
    /// (401/403) is its own verdict carrying the probe's
    /// error: the caller stops on it instead of POSTing.
    pub(crate) fn maintenance_branch_target_probe(
        &self,
        target_project: &str,
        package: &str,
    ) -> BranchTargetProbe {
        match self.list_packages(target_project) {
            Ok(names) => {
                let instance_prefix = format!("{package}.");
                if names
                    .iter()
                    .any(|name| name == package || name.starts_with(&instance_prefix))
                {
                    BranchTargetProbe::Present
                } else {
                    BranchTargetProbe::Absent
                }
            }
            Err(err) if err.status() == Some(404) => BranchTargetProbe::Absent,
            Err(err) if err.status() == Some(401) || err.kind() == ErrorKind::AuthFailed => {
                BranchTargetProbe::AuthFailed(err)
            }
            Err(err) => BranchTargetProbe::Unknown(Some(err)),
        }
    }

    /// Probe whether a maintenance branch landed completely:
    /// every expected instance (the dry-run branch report's
    /// target packages) must stand in the target project,
    /// each verified by its linkinfo naming the instance's
    /// source (or devel) package. Some but not all standing
    /// is a partial landing — one instance's presence proves
    /// nothing about the rest, so it must not synthesize a
    /// success — and none standing is absent. A listing or
    /// link read that fails another way is unknown.
    fn maintenance_branch_landed_probe(
        &self,
        target_project: &str,
        expected: &[MaintainedInstance],
    ) -> BranchTargetProbe {
        let names = match self.list_packages(target_project) {
            Ok(names) => names,
            Err(err) if err.status() == Some(404) => return BranchTargetProbe::Absent,
            Err(err) if err.status() == Some(401) || err.kind() == ErrorKind::AuthFailed => {
                return BranchTargetProbe::AuthFailed(err);
            }
            Err(err) => return BranchTargetProbe::Unknown(Some(err)),
        };
        let standing = expected
            .iter()
            .filter(|instance| names.contains(&instance.target_package))
            .count();
        if standing == 0 {
            return BranchTargetProbe::Absent;
        }
        if standing < expected.len() {
            return BranchTargetProbe::Partial;
        }
        for instance in expected {
            let mut expected_sources = vec![(
                instance.source_project.clone(),
                instance.source_package.clone(),
            )];
            if let (Some(devel_project), Some(devel_package)) =
                (&instance.devel_project, &instance.devel_package)
            {
                expected_sources.push((devel_project.clone(), devel_package.clone()));
            }
            match self.branch_landed_probe(
                target_project,
                &instance.target_package,
                &expected_sources,
            ) {
                BranchTargetProbe::Present => {}
                BranchTargetProbe::Partial => return BranchTargetProbe::Partial,
                // Vanished or unreadable between the listing
                // and the link read: completeness is unproven
                // either way.
                BranchTargetProbe::AuthFailed(err) => {
                    return BranchTargetProbe::AuthFailed(err);
                }
                BranchTargetProbe::Absent => return BranchTargetProbe::Unknown(None),
                BranchTargetProbe::Unknown(err) => return BranchTargetProbe::Unknown(err),
            }
        }
        BranchTargetProbe::Present
    }

    /// Branch `package` into its maintenance branch project and
    /// return where it landed. A mutation: the package name is
    /// validated first, then the DryRun guard — in dry-run nothing is
    /// branched and None is returned. The branch project defaults to
    /// `home:<user>:branches:OBS_Maintained:<package>` (the attribute,
    /// with `:` → `_`); pass a target project in `options` to override
    /// it; a target naming a maintained product is refused.
    /// Requires credentials; an unexpected response is an error.
    /// The server refuses to branch a package whose sources live in
    /// scmsync ("Fork it instead") — that refusal surfaces as the
    /// server's error. A server 5xx (or an ambiguous
    /// may-have-applied error) from the branch POST retries
    /// for a bounded 30 s when the target (explicit, or the
    /// server default above) is first proven by its package
    /// listing to hold no `<package>` or `<package>.*`
    /// instance and the dry-run branch report names the
    /// expected instances landing there: after each
    /// retryable error the target is probed again, all
    /// expected instances standing with verified links
    /// synthesizes the result, some but not all stops as
    /// partially landed, and none or unknown re-POSTs on a
    /// 5 s cadence honouring `Retry-After`. A target already
    /// holding an instance, a probe that cannot prove
    /// absence, or a dry-run report that cannot name the
    /// expected instances keeps the single-POST behaviour —
    /// completeness is never guessed from one instance.
    pub fn maintenance_branch(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<MaintenanceBranchResult>, GeectlError> {
        if !valid_obs_name(package) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS package name: {package:?}"),
            ));
        }
        // A maintained product is never branched into directly,
        // not even via the target override: the route is the
        // default branch project plus a maintenance incident
        // request.
        if let Some(target) = &options.target_project {
            refuse_maintained_product_target(self, target, "maintenance-branch", dry_run)?;
        }
        let defaults = MaintenanceBranchOptions::new();
        let attribute = if options.attribute != defaults.attribute {
            format!(" (attribute {})", options.attribute)
        } else {
            String::new()
        };
        let update_project_attribute =
            if options.update_project_attribute != defaults.update_project_attribute {
                format!(
                    " (update-project-attribute {})",
                    options.update_project_attribute
                )
            } else {
                String::new()
            };
        let what = match &options.target_project {
            Some(target) => format!(
                "branch maintained package {package} to {target}{attribute}{update_project_attribute}"
            ),
            None => {
                format!("branch maintained package {package}{attribute}{update_project_attribute}")
            }
        };
        // The plan names the check live performs and dry-run does
        // not: the branch POST fails when the package is not
        // maintained under the attribute.
        if !dry_run.allow(&format!(
            "{what} (unverified: dry-run does not check the package is maintained under the attribute)"
        )) {
            return Ok(None);
        }
        let url = build_url(
            &self.base,
            &["source"],
            &self.branch_query(package, options, false),
        );
        // The 5xx retry target: the explicit target, or the
        // server default `home:<user>:branches:<attribute with
        // `:` -> `_`>:<package>` when the credentials name a
        // user. The pre-probe lists the target project: only a
        // listing (or a 404) proving no `<package>` and no
        // `<package>.*` instance there yet goes on to name the
        // expected instances from the dry-run branch report,
        // and only a report naming a non-empty set of
        // instances all landing in the target makes the POST
        // eligible — a landed branch is then told apart from
        // a pre-existing or partial one by completeness, not
        // by any single instance. A present instance, an
        // unknown probe, or a report that fails, is empty,
        // names another target, or repeats a target package
        // keeps the single-POST behaviour; the live POST
        // stays the authoritative error either way.
        let retry_target: Option<String> = match &options.target_project {
            Some(target) => Some(target.clone()),
            None => self.credentials.username().map(|user| {
                format!(
                    "home:{user}:branches:{}:{package}",
                    options.attribute.replace(':', "_")
                )
            }),
        };
        let pre_probe = retry_target
            .as_ref()
            .map(|target| self.maintenance_branch_target_probe(target, package));
        if let Some(BranchTargetProbe::AuthFailed(err)) = &pre_probe {
            let err = err.clone();
            // The probe's own error propagates through the
            // permission-denied mapping — a 403 stays a 403
            // with the server's summary, and the `:Update`
            // fallback guidance rides along, like the POST's.
            let context = format!(
                "maintenance branch target probe failed, not posting: {}",
                err.context
            );
            return Err(map_maintenance_permission_denied(
                err.with_context(context),
                &what,
            ));
        }
        let expected_instances: Option<Vec<MaintainedInstance>> = match &retry_target {
            Some(target) if matches!(&pre_probe, Some(BranchTargetProbe::Absent)) => {
                match self.maintained_instances(package, options) {
                    Err(err)
                        if matches!(err.status(), Some(401 | 403))
                            || (err.kind() == ErrorKind::AuthFailed && !err.may_have_applied()) =>
                    {
                        return Err(err);
                    }
                    other => other.ok(),
                }
                .filter(|instances| {
                    !instances.is_empty()
                        && instances
                            .iter()
                            .all(|instance| &instance.target_project == target)
                        && {
                            let mut seen = std::collections::HashSet::new();
                            instances
                                .iter()
                                .all(|instance| seen.insert(&instance.target_package))
                        }
                })
            }
            _ => None,
        };
        let eligible = expected_instances.is_some();
        // A permission denial here names the `:Update` fallback:
        // branch the package from the `:Update` project instead.
        let outcome = self.post_branch_with_5xx_retry(
            &url,
            eligible,
            &|client: &Self| match (&retry_target, &expected_instances) {
                (Some(target), Some(expected)) => {
                    client.maintenance_branch_landed_probe(target, expected)
                }
                _ => BranchTargetProbe::Unknown(None),
            },
            &|| {
                // A single expected instance synthesizes the
                // full result the server would have named;
                // several name only the target project, like
                // the server's multi-package answer.
                let single =
                    expected_instances
                        .as_ref()
                        .and_then(|instances| match instances.as_slice() {
                            [instance] => Some(instance),
                            _ => None,
                        });
                MaintenanceBranchResult {
                    target_project: retry_target
                        .clone()
                        .expect("a landed probe implies a determinable target"),
                    target_package: single.map(|instance| instance.target_package.clone()),
                    source_project: single.map(|instance| instance.source_project.clone()),
                    source_package: single.map(|instance| instance.source_package.clone()),
                }
            },
            &|err| map_maintenance_permission_denied(err, &what),
            package,
        )?;
        let result = match outcome {
            BranchPostOutcome::Body(body) => {
                parse_maintenance_branch_result(&body).ok_or_else(|| {
                    GeectlError::new(ErrorKind::ServerError, "unexpected OBS branch response")
                })?
            }
            BranchPostOutcome::Landed(result) => result,
        };
        Ok(Some(result))
    }

    /// Create a maintenance incident directly in the maintenance
    /// project and return the incident project it opened
    /// (`openSUSE:Maintenance:<id>`). The team side of the incident
    /// flow: `request file-maintenance-incident` asks the team to
    /// start one; this opens the empty incident itself, which only
    /// a responsible maintenance team may do. `project` names the
    /// maintenance project; when omitted it is resolved from the
    /// server (`maintenance_project()`, the project carrying the
    /// `OBS:MaintenanceProject` attribute, or the `attribute`
    /// override when given and `project` is absent) — live mode
    /// only, since dry-run performs no reads at all. Combining
    /// `project` with `attribute` is an error: the attribute only
    /// resolves the project when none is named. A mutation: the
    /// project name and the attribute are validated first, then
    /// the DryRun guard — in dry-run nothing is created and None
    /// is returned. No
    /// maintained-product refusal: the target IS the maintenance
    /// project — this is the server-mediated incident creation,
    /// not a direct source write.
    /// Requires credentials; an unexpected response is an error.
    pub fn create_maintenance_incident(
        &self,
        project: Option<&str>,
        attribute: Option<&str>,
        message: Option<&str>,
        noaccess: bool,
        dry_run: &DryRun,
    ) -> Result<Option<MaintenanceIncidentResult>, GeectlError> {
        if let Some(project) = project
            && !valid_obs_name(project)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        if project.is_some() && attribute.is_some() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--attribute cannot be combined with --project: --attribute only resolves the maintenance project when --project is absent",
            ));
        }
        if let Some(attribute) = attribute {
            if !valid_attribute_name(attribute) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS attribute name: {attribute:?} (expected NAMESPACE:NAME)"),
                ));
            }
            // The attribute is interpolated into a single-quoted
            // XPath literal by maintenance_project (XPath has no
            // string escape), so a quote or a backslash in it would
            // break out of the literal.
            validate_search_term(attribute)?;
        }
        let what = match project {
            Some(project) => format!(
                "create maintenance incident in {project} (unverified: dry-run does not check the project exists)"
            ),
            None => match attribute {
                Some(attribute) => format!(
                    "create maintenance incident in the maintenance project (attribute {attribute}; unverified: dry-run does not search for it)"
                ),
                None => "create maintenance incident in the maintenance project (unverified: dry-run does not search for it)"
                    .to_string(),
            },
        };
        if !dry_run.allow(&what) {
            return Ok(None);
        }
        let target = match project {
            Some(project) => project.to_string(),
            None => self.maintenance_project(attribute)?,
        };
        let mut query = vec![("cmd", "createmaintenanceincident")];
        if noaccess {
            query.push(("noaccess", "1"));
        }
        let url = build_url(&self.base, &["source", target.as_str()], &query);
        let body = self
            .http
            .post(&url, message.unwrap_or(""), &self.credentials)?;
        let mut result = parse_create_maintenance_incident_result(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS create-incident response",
            )
        })?;
        result.project = target;
        Ok(Some(result))
    }

    /// Create the patchinfo of incident or PTF project `project`
    /// (`POST /source/<project>?cmd=createpatchinfo&name=<N>`),
    /// and return the package it landed in. Server-side only:
    /// the server generates the file content; no file is written
    /// by this leaf. The name is `patchinfo` when the project
    /// holds no patchinfo package, else the single matched name;
    /// `force` re-creates the file in the existing package
    /// (`force=1`). A single existing patchinfo without `force`
    /// is AlreadyExists; several is InvalidInput (update one
    /// explicitly). Success is the `<status code="ok">` body
    /// on the POST; a non-ok status body is the server
    /// refusing and proves no creation, and a body that is not
    /// a status document may have applied. The post-create
    /// re-list reports the one match; zero or several is a
    /// server error carrying the creation-proven signal, like
    /// a failed re-list. An ambiguous create POST names that
    /// it may have applied.
    /// Ordering:
    /// name, patchinfo-project scope, dry-run plan (zero I/O — not even
    /// the package list), credentials, credentialed probe, POST.
    /// Requires credentials; the probe reads the credentialed
    /// project listing (the public listing is blind on embargoed
    /// incidents). In dry-run None is returned and the plan is
    /// recorded. No new error kinds or exits.
    pub fn patchinfo_create(
        &self,
        project: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        require_patchinfo_project(self, project, "patchinfo-create", dry_run)?;
        if !dry_run.allow(&format!(
            "create patchinfo in {project} (unverified: dry-run does not list packages{})",
            if force { "; force" } else { "" }
        )) {
            return Ok(None);
        }
        let matches = patchinfo_matches(&self.list_packages(project)?);
        let name = match matches.len() {
            0 => "patchinfo".to_string(),
            1 if !force => {
                return Err(GeectlError::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "patchinfo {} already exists in {project}: use --force to re-create it, or patchinfo-update to update it",
                        matches[0]
                    ),
                ));
            }
            1 => matches[0].clone(),
            _ => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "several patchinfo packages exist in {project} ({}): use patchinfo-update explicitly",
                        matches.join(", ")
                    ),
                ));
            }
        };
        let mut query: Vec<(&str, &str)> = vec![("cmd", "createpatchinfo"), ("name", &name)];
        if force {
            query.push(("force", "1"));
        }
        let url = build_url(&self.base, &["source", project], &query);
        let body = self.http.post(&url, "", &self.credentials).map_err(|err| {
            if err.is_ambiguous_mutation_failure() {
                let context = if err.context.is_empty() {
                    format!(
                        "creating the patchinfo in {project} may have applied; a retry without --force may meet the patchinfo already existing"
                    )
                } else {
                    format!(
                        "creating the patchinfo in {project} may have applied; a retry without --force may meet the patchinfo already existing ({})",
                        err.context
                    )
                };
                err.with_context(context).with_may_have_applied()
            } else {
                err
            }
        })?;
        require_patchinfo_status_ok(
            &body,
            &format!("patchinfo create in {project}"),
            "the patchinfo may have been created",
        )?;
        // The create POST landed: a re-list failure or a
        // surprising match count reports the creation as proven,
        // so the patchinfo existing on a retry is explained.
        let after = patchinfo_matches(&self.list_packages(project).map_err(|err| {
            err.with_context(format!(
                "the patchinfo create in {project} already succeeded, but re-listing the project failed; the patchinfo may now exist"
            ))
            .with_creation_proven()
        })?);
        match after.len() {
            1 => {
                let name = after[0].clone();
                if !valid_obs_name(&name) {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected OBS response: patchinfo create in {project} already succeeded yet reported an invalid package name: {name:?}"
                        ),
                    )
                    .with_creation_proven());
                }
                Ok(Some(name))
            }
            0 => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS response: patchinfo create already succeeded in {project} yet no patchinfo package exists"
                ),
            )
            .with_creation_proven()),
            _ => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS response: patchinfo create already succeeded in {project} and several patchinfo packages exist after it ({}): concurrent create?",
                    after.join(", ")
                ),
            )
            .with_creation_proven()),
        }
    }

    /// Update the patchinfo of `package` in incident or PTF project
    /// `project` (`POST /source/<project>/<package>?cmd=updatepatchinfo`),
    /// and return the package. Server-side only: the server
    /// collects the issues and packages; no file is written by
    /// this leaf. An absent package is NotFound, from the
    /// pre-check and from the server's 404 alike — the server
    /// also answers 404 (`patchinfo_not_found`) for a package
    /// that exists but carries no patchinfo, so that surfaces
    /// as NotFound through the generic status mapping, not
    /// InvalidInput. Success is the `<status code="ok">` body
    /// on the POST; a non-ok status body is the server
    /// refusing, and a body that is not a status document may
    /// have applied. An ambiguous update POST names that it
    /// may have applied. Ordering: names, patchinfo-project scope, dry-run
    /// plan (zero I/O), credentials, credentialed probe, POST.
    /// Requires credentials. In dry-run None is returned and
    /// the plan is recorded. No new error kinds or exits.
    pub fn patchinfo_update(
        &self,
        project: &str,
        package: &str,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        require_patchinfo_project(self, project, "patchinfo-update", dry_run)?;
        if !dry_run.allow(&format!(
            "update patchinfo for {project}/{package} (unverified: dry-run does not list packages)"
        )) {
            return Ok(None);
        }
        let packages = self.list_packages(project)?;
        if !packages.iter().any(|name| name == package) {
            return Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("package {package} not found in {project}"),
            ));
        }
        let url = build_url(
            &self.base,
            &["source", project, package],
            &[("cmd", "updatepatchinfo")],
        );
        let body = self.http.post(&url, "", &self.credentials).map_err(|err| {
            if err.is_ambiguous_mutation_failure() {
                let context = if err.context.is_empty() {
                    format!("updating the patchinfo for {project}/{package} may have applied")
                } else {
                    format!(
                        "updating the patchinfo for {project}/{package} may have applied ({})",
                        err.context
                    )
                };
                err.with_context(context).with_may_have_applied()
            } else {
                err
            }
        })?;
        require_patchinfo_status_ok(
            &body,
            &format!("patchinfo update for {project}/{package}"),
            "the patchinfo may have been updated",
        )?;
        Ok(Some(package.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::obs::test_support::{
        ControllableRetryClock, FakeHttp, basic_credentials, run_test_in_subprocess,
    };

    #[test]
    fn maintenance_result_parsers_trim_unescape_and_first_wins() {
        // A padded or entity-encoded name still parses: failing
        // validation after the branch/incident landed invites a
        // duplicate on retry. A duplicate row is first-wins, like
        // `status_data`.
        let body = "<status code=\"ok\"><data name=\"target_project\"> home&#58;alice:branches:OBS_Maintained:foo </data><data name=\"target_project\">home:bob:branches:OBS_Maintained:foo</data><data name=\"target_package\"> foo </data><data name=\"project\">openSUSE:Leap:15.6:Update</data><data name=\"package\">foo</data></status>";
        let result = parse_maintenance_branch_result(body).unwrap();
        assert_eq!(
            result.target_project,
            "home:alice:branches:OBS_Maintained:foo"
        );
        assert_eq!(result.target_package.as_deref(), Some("foo"));
        let incident = parse_create_maintenance_incident_result(
            "<status code=\"ok\"><data name=\"targetproject\"> openSUSE&#58;Maintenance:1234 </data><data name=\"targetproject\">openSUSE:Maintenance:9999</data></status>",
        )
        .unwrap();
        assert_eq!(incident.incident_project, "openSUSE:Maintenance:1234");
        // A bare ampersand is not a valid entity reference.
        assert_eq!(
            parse_maintenance_branch_result(
                "<status code=\"ok\"><data name=\"target_project\">home:alice&ampx</data></status>"
            ),
            None
        );
        assert_eq!(
            parse_create_maintenance_incident_result(
                "<status code=\"ok\"><data name=\"targetproject\">openSUSE:Maintenance:1234&ampx</data></status>"
            ),
            None
        );
    }

    #[test]
    fn patchinfo_create_relist_failure_names_the_landed_create() {
        // The create POST succeeded; the re-list failing must say
        // the patchinfo may now exist, with the creation-proven
        // signal, so a retry meeting AlreadyExists is explained.
        let http = FakeHttp::new()
            .with_get_result_sequence(
                PATCHINFO_LIST_URL,
                &[Ok(&directory_of(&["foo"])), Err(ErrorKind::ServerError)],
            )
            .with_post(PATCHINFO_CREATE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
            .unwrap_err();
        assert!(err.creation_proven(), "{err}");
        assert!(err.to_string().contains("already"), "{err}");
    }

    #[test]
    fn patchinfo_ambiguous_post_names_may_have_applied() {
        // An ambiguous create/update POST may have landed: the
        // error says so and keeps the may-have-applied signal.
        let http = FakeHttp::new()
            .with_get(PATCHINFO_LIST_URL, &directory_of(&["foo"]))
            .with_post_error_status_may_have_applied(
                PATCHINFO_CREATE_URL,
                ErrorKind::ServerError,
                500,
            );
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
            .unwrap_err();
        assert!(err.may_have_applied(), "{err}");
        assert!(err.to_string().contains("may have"), "{err}");

        let http = FakeHttp::new()
            .with_get(PATCHINFO_LIST_URL, &directory_of(&["patchinfo", "foo"]))
            .with_post_error_status_may_have_applied(
                PATCHINFO_UPDATE_URL,
                ErrorKind::ServerError,
                500,
            );
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_update(PATCHINFO_PROJECT, "patchinfo", &DryRun::new(false))
            .unwrap_err();
        assert!(err.may_have_applied(), "{err}");
        assert!(err.to_string().contains("may have"), "{err}");
    }

    #[test]
    fn patchinfo_unflagged_ambiguous_post_names_may_have_applied() {
        // The real POST transport answers a 5xx or a lost
        // response without the may-have-applied flag: the
        // create/update may have landed, so the error names it
        // and carries the signal.
        for (kind, status) in [
            (ErrorKind::ServerError, Some(500)),
            (ErrorKind::Timeout, None),
            (ErrorKind::NetworkError, None),
        ] {
            let http = FakeHttp::new().with_get(PATCHINFO_LIST_URL, &directory_of(&["foo"]));
            let http = match status {
                Some(status) => http.with_post_error_status(PATCHINFO_CREATE_URL, kind, status),
                None => http.with_post_error(PATCHINFO_CREATE_URL, kind),
            };
            let client = patchinfo_client(&http);
            let err = client
                .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
                .unwrap_err();
            assert!(err.may_have_applied(), "create {kind:?}: {err}");
            assert!(
                err.to_string().contains("may have"),
                "create {kind:?}: {err}"
            );
            assert_eq!(err.to_json()["error"]["may_have_applied"], true);

            let http =
                FakeHttp::new().with_get(PATCHINFO_LIST_URL, &directory_of(&["patchinfo", "foo"]));
            let http = match status {
                Some(status) => http.with_post_error_status(PATCHINFO_UPDATE_URL, kind, status),
                None => http.with_post_error(PATCHINFO_UPDATE_URL, kind),
            };
            let client = patchinfo_client(&http);
            let err = client
                .patchinfo_update(PATCHINFO_PROJECT, "patchinfo", &DryRun::new(false))
                .unwrap_err();
            assert!(err.may_have_applied(), "update {kind:?}: {err}");
            assert!(
                err.to_string().contains("may have"),
                "update {kind:?}: {err}"
            );
            assert_eq!(err.to_json()["error"]["may_have_applied"], true);
        }
    }

    #[test]
    fn patchinfo_non_ok_status_body_is_not_landed() {
        // A 200 carrying a non-ok status document is the server
        // refusing: create must not re-list or stamp
        // creation-proven, and update must not report success.
        // A body that is not a status document at all proves
        // neither landing nor refusal: it carries
        // may-have-applied instead.
        for (body, may_have) in [
            (
                "<status code=\"error\"><summary>nope</summary></status>",
                false,
            ),
            ("<html>oops</html>", true),
        ] {
            let http = FakeHttp::new()
                .with_get(PATCHINFO_LIST_URL, &directory_of(&["foo"]))
                .with_post(PATCHINFO_CREATE_URL, body);
            let client = patchinfo_client(&http);
            let err = client
                .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "create {body}: {err}");
            assert!(!err.creation_proven(), "create {body}: {err}");
            assert_eq!(err.may_have_applied(), may_have, "create {body}: {err}");
            assert_eq!(
                err.is_ambiguous_mutation_failure(),
                may_have,
                "create {body}: {err}"
            );
            // No re-list after a create that did not prove landed:
            // the one list read is the pre-create probe.
            let lists = http
                .get_calls()
                .iter()
                .filter(|(url, _)| url == PATCHINFO_LIST_URL)
                .count();
            assert_eq!(lists, 1, "create {body}");

            let http = FakeHttp::new()
                .with_get(PATCHINFO_LIST_URL, &directory_of(&["patchinfo", "foo"]))
                .with_post(PATCHINFO_UPDATE_URL, body);
            let client = patchinfo_client(&http);
            let err = client
                .patchinfo_update(PATCHINFO_PROJECT, "patchinfo", &DryRun::new(false))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "update {body}: {err}");
            assert_eq!(err.may_have_applied(), may_have, "update {body}: {err}");
            assert_eq!(
                err.is_ambiguous_mutation_failure(),
                may_have,
                "update {body}: {err}"
            );
        }
    }

    fn dry_run_report() -> &'static str {
        "<collection><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"><devel project=\"devel:languages:python\" package=\"foo\" /><target project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:15.6:Update\" /></package><package project=\"openSUSE:Leap:15.5:Update\" package=\"foo\"><target project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:15.5:Update\" /></package></collection>"
    }

    /// The dry-run branch URL for `foo` with the default
    /// attributes: the key every `foo` dry-run test posts to.
    const DRY_RUN_URL: &str = "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo&dryrun=1";

    /// The transport-shaped 404 context for the `foo` dry-run:
    /// the URL, the status, and the server's `<summary>`
    /// diagnosis — what the real client carries in the error.
    fn dry_run_not_found(diagnosis: &str) -> String {
        format!("{DRY_RUN_URL} returned 404: {diagnosis}")
    }

    #[test]
    fn maintained_instances_parses_dry_run_report() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo&dryrun=1",
            dry_run_report(),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let instances = client
            .maintained_instances("foo", &MaintenanceBranchOptions::new())
            .unwrap();
        assert_eq!(
            instances,
            vec![
                MaintainedInstance {
                    source_project: "openSUSE:Leap:15.6:Update".to_string(),
                    source_package: "foo".to_string(),
                    devel_project: Some("devel:languages:python".to_string()),
                    devel_package: Some("foo".to_string()),
                    target_project: "home:alice:branches:OBS_Maintained:foo".to_string(),
                    target_package: "foo.openSUSE_Leap_15.6_Update".to_string(),
                },
                MaintainedInstance {
                    source_project: "openSUSE:Leap:15.5:Update".to_string(),
                    source_package: "foo".to_string(),
                    devel_project: None,
                    devel_package: None,
                    target_project: "home:alice:branches:OBS_Maintained:foo".to_string(),
                    target_package: "foo.openSUSE_Leap_15.5_Update".to_string(),
                },
            ]
        );
        // The listing is a POST (the branch command), with an empty
        // body, and it carried the credentials.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].1, "");
        assert!(posted[0].2);
    }

    #[test]
    fn maintained_instances_reject_nested_singletons_and_pin_status_data_rows() {
        // A nested second devel/target is a duplicate, not
        // part of the outer element whole.
        for body in [
            "<collection><package project=\"a\" package=\"foo\"><devel project=\"d\" package=\"foo\"><devel project=\"e\" package=\"foo\"/></devel><target project=\"t\" package=\"foo\"/></package></collection>",
            "<collection><package project=\"a\" package=\"foo\"><target project=\"t\" package=\"foo\"><target project=\"u\" package=\"foo\"/></target></package></collection>",
        ] {
            assert_eq!(parse_maintained_instances(body), None, "{body}");
        }
        // A nested data element reads as the outer row whole.
        assert_eq!(
            status_data_rows(
                "<status code=\"ok\"><data name=\"target_project\">a<data name=\"x\">b</data>c</data></status>"
            ),
            Some(vec![(
                "target_project".to_string(),
                "a<data name=\"x\">b</data>c".to_string()
            )])
        );
    }

    #[test]
    fn maintained_instances_empty_collection_is_empty() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo&dryrun=1",
            "<collection></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .maintained_instances("foo", &MaintenanceBranchOptions::new())
                .unwrap(),
            Vec::<MaintainedInstance>::new()
        );
    }

    #[test]
    fn project_update_project_reads_the_recorded_update_project() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Leap:15.6/_attribute/OBS:UpdateProject",
            "<attributes>\n  <attribute name=\"UpdateProject\" namespace=\"OBS\">\n    <value>openSUSE:Leap:15.6:Update</value>\n  </attribute>\n</attributes>\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.project_update_project("openSUSE:Leap:15.6").unwrap(),
            Some("openSUSE:Leap:15.6:Update".to_string())
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/_attribute/OBS:UpdateProject"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn project_update_project_empty_attributes_is_none() {
        // The server's no-attribute answer: the project records
        // no update project, so none may be guessed.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/SUSE:SLE-15-SP6:GA/_attribute/OBS:UpdateProject",
            "<attributes/>\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.project_update_project("SUSE:SLE-15-SP6:GA").unwrap(),
            None
        );
    }

    #[test]
    fn project_update_project_malformed_or_unknown_is_an_error_never_none() {
        let url = "https://api.opensuse.org/source/openSUSE:Leap:15.6/_attribute/OBS:UpdateProject";
        for body in [
            "<attributes><attribute namespace=\"OBS\" name=\"Other\"><value>x</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"/></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value>not a project</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value>a</value></attribute><attribute namespace=\"OBS\" name=\"UpdateProject\"><value>b</value></attribute></attributes>",
            // Junk text, a foreign element, or a nested
            // attribute is not the empty no-update-project
            // answer.
            "<attributes>junk</attributes>",
            "<attributes><foo/></attributes>",
            "<attributes><wrap><attribute namespace=\"OBS\" name=\"UpdateProject\"><value>openSUSE:Leap:15.6:Update</value></attribute></wrap></attributes>",
            // Markup inside <value> is not text either: the
            // value is pure text or the document is malformed,
            // judged in the shared parser, not by the project
            // name check downstream.
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value><value>openSUSE:Leap:15.6:Update</value></value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value><foo/>openSUSE:Leap:15.6:Update</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value><![CDATA[openSUSE:Leap:15.6:Update]]></value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value><!--x-->openSUSE:Leap:15.6:Update</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value><?pi x?>openSUSE:Leap:15.6:Update</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value>< openSUSE:Leap:15.6:Update</value></attribute></attributes>",
            // A foreign attribute beside the matching one, and
            // unknown attributes on the root, the attribute, or
            // its value, refuse in the shared parser.
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>x</value></attribute><attribute namespace=\"OBS\" name=\"UpdateProject\"><value>openSUSE:Leap:15.6:Update</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value>openSUSE:Leap:15.6:Update</value></attribute><attribute namespace=\"OSRT\" name=\"Config\"><value>x</value></attribute></attributes>",
            "<attributes count=\"1\"><attribute namespace=\"OBS\" name=\"UpdateProject\"><value>openSUSE:Leap:15.6:Update</value></attribute></attributes>",
            "<attributes count=\"1\"/>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\" extra=\"1\"><value>openSUSE:Leap:15.6:Update</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"UpdateProject\"><value extra=\"1\">openSUSE:Leap:15.6:Update</value></attribute></attributes>",
        ] {
            let http = FakeHttp::new().with_get(url, body);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .project_update_project("openSUSE:Leap:15.6")
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "body: {body:?}");
        }
        // An instance with no OBS:UpdateProject attribute type
        // records none anywhere: proven None, not an error.
        let http = FakeHttp::new().with_get_error_text(
            url,
            ErrorKind::NotFound,
            "Attribute Type OBS:UpdateProject does not exist",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.project_update_project("openSUSE:Leap:15.6").unwrap(),
            None
        );
        // Any other 404 is an unknown project, never no update
        // project.
        let http = FakeHttp::new().with_get_error(url, ErrorKind::NotFound);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .project_update_project("openSUSE:Leap:15.6")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        // An invalid project name refuses before any read.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.project_update_project("not a project").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn maintained_instances_not_found_is_empty() {
        // The branch dry-run answers 404 ("no packages found by
        // search criteria") when no maintained instance matches —
        // the server never returns an empty collection — so that
        // 404, and only that 404, is the empty list, not a failed
        // lookup.
        let http = FakeHttp::new().with_post_error_text_status(
            DRY_RUN_URL,
            ErrorKind::NotFound,
            &dry_run_not_found(NO_MAINTAINED_INSTANCES_DIAGNOSIS),
            404,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .maintained_instances("foo", &MaintenanceBranchOptions::new())
                .unwrap(),
            Vec::<MaintainedInstance>::new()
        );
    }

    /// The sourceinfo URL for `foo` in the 15.6 update project:
    /// the key every `source_version` test reads.
    const SOURCEINFO_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Leap:15.6:Update/foo?view=info";

    fn sourceinfo_body(version: &str) -> String {
        format!(
            "<sourceinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" srcmd5=\"abc\" verifymd5=\"abc\" rev=\"1\" vrev=\"1\" version=\"{version}\" filename=\"foo.spec\"/>"
        )
    }

    #[test]
    fn source_version_reads_the_version_attribute() {
        let http = FakeHttp::new().with_get(SOURCEINFO_URL, &sourceinfo_body("9.1"));
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .source_version("openSUSE:Leap:15.6:Update", "foo")
                .unwrap(),
            Some("9.1".to_string())
        );
        // The read is authenticated: the maintained instances it
        // versions may be hidden from the public read.
        let gets = http.get_calls();
        assert_eq!(gets.len(), 1);
        assert_eq!(gets[0].0, SOURCEINFO_URL);
        assert!(gets[0].1);
    }

    #[test]
    fn source_version_unknown_is_none() {
        let http = FakeHttp::new().with_get(SOURCEINFO_URL, &sourceinfo_body("unknown"));
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .source_version("openSUSE:Leap:15.6:Update", "foo")
                .unwrap(),
            None
        );
    }

    #[test]
    fn source_version_missing_attribute_is_none() {
        let http = FakeHttp::new().with_get(
            SOURCEINFO_URL,
            "<sourceinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" srcmd5=\"abc\" rev=\"1\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .source_version("openSUSE:Leap:15.6:Update", "foo")
                .unwrap(),
            None
        );
    }

    #[test]
    fn source_version_empty_version_is_none() {
        let http = FakeHttp::new().with_get(SOURCEINFO_URL, &sourceinfo_body(""));
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .source_version("openSUSE:Leap:15.6:Update", "foo")
                .unwrap(),
            None
        );
    }

    #[test]
    fn source_version_not_found_propagates() {
        // A 404 propagates — the caller listed the instance, so a
        // vanished source is inconsistent state, never an absent
        // version.
        let http = FakeHttp::new().with_get_error(SOURCEINFO_URL, ErrorKind::NotFound);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .source_version("openSUSE:Leap:15.6:Update", "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn source_version_missing_sourceinfo_is_a_server_error() {
        let http = FakeHttp::new().with_get(SOURCEINFO_URL, "<collection></collection>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .source_version("openSUSE:Leap:15.6:Update", "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn source_version_rejects_an_invalid_name() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .source_version("openSUSE:Leap:15.6:Update", "foo bar")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn maintained_instances_typed_status_decides_not_the_message() {
        // The status rides on the error as a typed datum: a 404
        // carrying the no-match diagnosis is the empty answer
        // even when the message does not spell "returned 404",
        // and a 410 is a failed lookup even when its message
        // does. The message wording never decides.
        let http = FakeHttp::new().with_post_error_text_status(
            DRY_RUN_URL,
            ErrorKind::NotFound,
            NO_MAINTAINED_INSTANCES_DIAGNOSIS,
            404,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .maintained_instances("foo", &MaintenanceBranchOptions::new())
                .unwrap(),
            Vec::<MaintainedInstance>::new()
        );
        let http = FakeHttp::new().with_post_error_text_status(
            DRY_RUN_URL,
            ErrorKind::NotFound,
            &dry_run_not_found(NO_MAINTAINED_INSTANCES_DIAGNOSIS),
            410,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintained_instances("foo", &MaintenanceBranchOptions::new())
            .unwrap_err();
        assert_eq!(err.status(), Some(410));
    }

    #[test]
    fn maintained_instances_mid_list_not_found_is_error() {
        // A 404 raised after instances were found — a link target
        // deleted mid-list — carries the target's diagnosis, not
        // the no-match one: a failed lookup, never an empty list,
        // so the delete guards fail closed instead of passing a
        // package that is still shipped.
        let http = FakeHttp::new().with_post_error_text_status(
            DRY_RUN_URL,
            ErrorKind::NotFound,
            &dry_run_not_found("Package not found: openSUSE:Leap:15.6:Update/foo"),
            404,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintained_instances("foo", &MaintenanceBranchOptions::new())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn maintained_instances_unknown_attribute_not_found_is_error() {
        // A nonexistent --attribute 404s with "Attribute Type
        // NOPE:X does not exist", not the no-match diagnosis: the
        // bogus attribute is an error, never "no maintained
        // instances".
        let url = "https://api.opensuse.org/source?cmd=branch&attribute=NOPE%3AX&update_project_attribute=OBS%3AUpdateProject&package=foo&dryrun=1";
        let http = FakeHttp::new().with_post_error_text_status(
            url,
            ErrorKind::NotFound,
            &format!("{url} returned 404: Attribute Type NOPE:X does not exist"),
            404,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = MaintenanceBranchOptions::new()
            .with_attribute("NOPE:X")
            .unwrap();
        let err = client.maintained_instances("foo", &options).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn maintained_instances_gone_is_error_not_empty() {
        // A 410 carries the same NotFound kind as a 404, so the
        // diagnosis alone cannot tell them apart: a gone-for-good
        // answer carrying the no-match words is a failed lookup,
        // never "no maintained instances".
        let http = FakeHttp::new().with_post_error_text_status(
            DRY_RUN_URL,
            ErrorKind::NotFound,
            &format!("{DRY_RUN_URL} returned 410: {NO_MAINTAINED_INSTANCES_DIAGNOSIS}"),
            410,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintained_instances("foo", &MaintenanceBranchOptions::new())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn maintained_instances_bare_not_found_is_error() {
        // A 404 with no diagnosis at all is a failed lookup too:
        // only the no-match diagnosis reads as empty.
        let http = FakeHttp::new().with_post_error_text_status(
            DRY_RUN_URL,
            ErrorKind::NotFound,
            &format!("{DRY_RUN_URL} returned 404"),
            404,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintained_instances("foo", &MaintenanceBranchOptions::new())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn maintained_instances_malformed_is_server_error_not_empty() {
        // Not a collection at all: a failed lookup, never "no
        // maintained instances".
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo&dryrun=1",
            "not xml",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintained_instances("foo", &MaintenanceBranchOptions::new())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // A package element without a target is malformed too.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo&dryrun=1",
            "<collection><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"></package></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintained_instances("foo", &MaintenanceBranchOptions::new())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn maintained_instances_without_credentials_fails_closed() {
        // Without credentials the client refuses at construction,
        // before any request.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, crate::auth::Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn maintained_instances_rejects_invalid_package_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .maintained_instances("foo/bar", &MaintenanceBranchOptions::new())
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_live_returns_target() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"target_project\">home:alice:branches:OBS_Maintained:foo</data><data name=\"target_package\">foo</data><data name=\"project\">openSUSE:Leap:15.6:Update</data><data name=\"package\">foo</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert_eq!(
            client
                .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &dry)
                .unwrap(),
            Some(MaintenanceBranchResult {
                target_project: "home:alice:branches:OBS_Maintained:foo".to_string(),
                target_package: Some("foo".to_string()),
                source_project: Some("openSUSE:Leap:15.6:Update".to_string()),
                source_package: Some("foo".to_string()),
            })
        );
        // No dryrun flag on the live call, empty body, credentials sent.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo"
        );
        assert_eq!(posted[0].1, "");
        assert!(posted[0].2);
    }

    #[test]
    fn maintenance_branch_retries_a_500_then_succeeds() {
        // The default target listing proves no instance yet
        // before the POST, the dry-run report names the one
        // expected instance, and still none stands after the
        // 500, so the branch re-POSTs on the cadence and
        // succeeds.
        let target_listing =
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo";
        let post_url = "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo";
        let http = FakeHttp::new()
            .with_get(target_listing, "<directory/>")
            .with_post(
                &format!("{post_url}&dryrun=1"),
                "<collection><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"><target project=\"home:scarabeus_iv:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:15.6:Update\"/></package></collection>",
            )
            .with_post_error_status_sequence(post_url, &[(ErrorKind::ServerError, 500)])
            .with_post(
                post_url,
                "<status code=\"ok\"><data name=\"target_project\">home:scarabeus_iv:branches:OBS_Maintained:foo</data><data name=\"target_package\">foo.openSUSE_Leap_15.6_Update</data></status>",
            );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let result = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap()
            .expect("a live maintenance branch returns a result");
        assert_eq!(
            result.target_project,
            "home:scarabeus_iv:branches:OBS_Maintained:foo"
        );
        // The dry-run report plus the two live POSTs.
        assert_eq!(http.post_calls().len(), 3);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn maintenance_branch_target_probe_403_preserves_the_permission_denial() {
        // A forbidden target listing is a permission denial:
        // the probe's own 403, the server summary, and the
        // :Update fallback guidance all survive, and no
        // branch POST follows.
        let target_listing =
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo";
        let http = FakeHttp::new().with_get_error_text_status(
            target_listing,
            ErrorKind::AuthFailed,
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo returned 403: no permission to list the target",
            403,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.status(), Some(403));
        assert!(err.context.contains("permission denied"), "{}", err.context);
        assert!(
            err.context.contains("no permission to list the target"),
            "{}",
            err.context
        );
        assert!(
            err.context.contains(":Update project instead"),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_dry_run_403_stops_before_the_live_post() {
        // A 403 from the maintained-instances dry run is an
        // auth refusal: no live POST follows it.
        let target_listing =
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo";
        let post_url = "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo";
        let http = FakeHttp::new()
            .with_get(target_listing, "<directory/>")
            .with_post_error_status_sequence(
                &format!("{post_url}&dryrun=1"),
                &[(ErrorKind::AuthFailed, 403)],
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.status(), Some(403));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn maintenance_branch_500_that_landed_probes_success_without_a_second_post() {
        // The 500 answered after the branch landed: the probe
        // after the sleep finds every expected instance (the
        // dry-run report's one) standing with its link
        // verified, and the result is synthesized in full —
        // no second live POST.
        let target_listing =
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo";
        let post_url = "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo";
        let http = FakeHttp::new()
            .with_get_result_sequence(
                target_listing,
                &[
                    Ok("<directory/>"),
                    Ok("<directory><entry name=\"foo.openSUSE_Leap_15.6_Update\"/></directory>"),
                ],
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo/foo.openSUSE_Leap_15.6_Update",
                "<directory name=\"foo.openSUSE_Leap_15.6_Update\"><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"/></directory>",
            )
            .with_post(
                &format!("{post_url}&dryrun=1"),
                "<collection><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"><target project=\"home:scarabeus_iv:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:15.6:Update\"/></package></collection>",
            )
            .with_post_error_status_sequence(post_url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let result = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap()
            .expect("a landed maintenance branch returns a result");
        assert_eq!(
            result,
            MaintenanceBranchResult {
                target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                target_package: Some("foo.openSUSE_Leap_15.6_Update".to_string()),
                source_project: Some("openSUSE:Leap:15.6:Update".to_string()),
                source_package: Some("foo".to_string()),
            }
        );
        // The dry-run report plus the one live POST.
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn maintenance_branch_pre_existing_instance_does_not_retry_a_500() {
        // An instance already stands in the target, so its
        // presence after a 500 would prove nothing: one POST,
        // its error as-is.
        let target_listing =
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo";
        let post_url = "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo";
        let http = FakeHttp::new()
            .with_get(
                target_listing,
                "<directory><entry name=\"foo.openSUSE_Leap_15.6_Update\"/></directory>",
            )
            .with_post_error_status_sequence(post_url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let err = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::ZERO);
    }

    #[test]
    fn maintenance_branch_500_with_some_instances_is_partial_not_success() {
        // Two instances are expected and one stands after
        // the 500: any-instance presence is not completeness,
        // so the branch is partially landed — no synthesized
        // success, no re-POST into the standing instance.
        let target_listing =
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo";
        let post_url = "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo";
        let http = FakeHttp::new()
            .with_get_result_sequence(
                target_listing,
                &[
                    Ok("<directory/>"),
                    Ok("<directory><entry name=\"foo.openSUSE_Leap_15.6_Update\"/></directory>"),
                ],
            )
            .with_post(
                &format!("{post_url}&dryrun=1"),
                "<collection><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"><target project=\"home:scarabeus_iv:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:15.6:Update\"/></package><package project=\"openSUSE:Leap:16.0:Update\" package=\"foo\"><target project=\"home:scarabeus_iv:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:16.0:Update\"/></package></collection>",
            )
            .with_post_error_status_sequence(post_url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let err = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert!(err.may_have_applied(), "{err}");
        assert!(err.context.contains("partially landed"), "{}", err.context);
        // The dry-run report plus the one live POST.
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn maintenance_branch_500_with_all_instances_landed_probes_success() {
        // Every expected instance stands with its link
        // verified after the 500: the multi-instance result
        // names only the target project, with no second
        // live POST.
        let target_listing =
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo";
        let post_url = "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo";
        let http = FakeHttp::new()
            .with_get_result_sequence(
                target_listing,
                &[
                    Ok("<directory/>"),
                    Ok("<directory><entry name=\"foo.openSUSE_Leap_15.6_Update\"/><entry name=\"foo.openSUSE_Leap_16.0_Update\"/></directory>"),
                ],
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo/foo.openSUSE_Leap_15.6_Update",
                "<directory name=\"foo.openSUSE_Leap_15.6_Update\"><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo/foo.openSUSE_Leap_16.0_Update",
                "<directory name=\"foo.openSUSE_Leap_16.0_Update\"><linkinfo project=\"openSUSE:Leap:16.0:Update\" package=\"foo\"/></directory>",
            )
            .with_post(
                &format!("{post_url}&dryrun=1"),
                "<collection><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"><target project=\"home:scarabeus_iv:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:15.6:Update\"/></package><package project=\"openSUSE:Leap:16.0:Update\" package=\"foo\"><target project=\"home:scarabeus_iv:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:16.0:Update\"/></package></collection>",
            )
            .with_post_error_status_sequence(post_url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let result = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap()
            .expect("a landed maintenance branch returns a result");
        assert_eq!(
            result,
            MaintenanceBranchResult {
                target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                target_package: None,
                source_project: None,
                source_package: None,
            }
        );
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn maintenance_branch_without_an_expected_set_does_not_retry_a_500() {
        // The target listing proves absence but the dry-run
        // report fails, so the expected instances are
        // unknown: completeness cannot be probed, and the
        // live POST keeps the single-POST behaviour with its
        // error as the authoritative one.
        let target_listing =
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:OBS_Maintained:foo";
        let post_url = "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo";
        let http = FakeHttp::new()
            .with_get(target_listing, "<directory/>")
            .with_post_error_status(&format!("{post_url}&dryrun=1"), ErrorKind::ServerError, 500)
            .with_post_error_status_sequence(post_url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let err = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        // The failed dry-run report plus the one live POST.
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::ZERO);
    }

    #[test]
    fn maintenance_branch_multi_package_reports_only_project() {
        // Several packages branched: the server reports only the
        // target project (plus the deprecated targetproject alias,
        // which the parser ignores).
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"target_project\">home:alice:branches:OBS_Maintained:foo</data><data name=\"targetproject\">home:alice:branches:OBS_Maintained:foo</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert_eq!(
            client
                .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &dry)
                .unwrap(),
            Some(MaintenanceBranchResult {
                target_project: "home:alice:branches:OBS_Maintained:foo".to_string(),
                target_package: None,
                source_project: None,
                source_package: None,
            })
        );
    }

    #[test]
    fn maintained_product_guard_dry_run_marks_a_failed_lookup() {
        // Dry-run with credentials and a failing attribute lookup:
        // the guard records the gap in the plan instead of
        // promising a write live would refuse.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        refuse_maintained_product_target(&client, "openSUSE:Factory", "copy-package", &dry)
            .unwrap();
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] unverified: could not check whether openSUSE:Factory is a maintained product (maintenance lookup failed); live may refuse this write".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_transport_failure_writes_nothing() {
        // The target-project guard runs before the branch POST:
        // when its maintenance lookup fails on transport, the
        // composite fails closed and posts nothing — a transient
        // outage at guard time that recovers before the POST must
        // not let an attribute-maintained target through.
        let http = FakeHttp::new().with_get_error(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
            ErrorKind::NetworkError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = MaintenanceBranchOptions::new()
            .with_target_project("openSUSE:Factory")
            .unwrap();
        let err = client
            .maintenance_branch("foo", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_dry_run_returns_none_and_posts_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        assert_eq!(
            client
                .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &dry)
                .unwrap(),
            None
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: branch maintained package foo (unverified: dry-run does not check the package is maintained under the attribute)".to_string()]
        );
    }

    #[test]
    fn maintenance_branch_dry_run_names_a_non_default_attribute() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let options = MaintenanceBranchOptions::new()
            .with_attribute("OBS:Custom")
            .unwrap();
        assert_eq!(
            client.maintenance_branch("foo", &options, &dry).unwrap(),
            None
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: branch maintained package foo (attribute OBS:Custom) (unverified: dry-run does not check the package is maintained under the attribute)".to_string()
            ]
        );
    }

    #[test]
    fn maintenance_branch_dry_run_rejects_invalid_package() {
        // Validation runs before the DryRun guard: a dry-run with an
        // invalid package name fails, like the filing methods.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        assert!(
            client
                .maintenance_branch("foo/bar", &MaintenanceBranchOptions::new(), &dry)
                .is_err()
        );
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn maintenance_branch_with_target_project_override() {
        let options = MaintenanceBranchOptions::new()
            .with_target_project("home:alice:branches:custom")
            .unwrap();
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo&target_project=home%3Aalice%3Abranches%3Acustom",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"target_project\">home:alice:branches:custom</data><data name=\"target_package\">foo</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert_eq!(
            client
                .maintenance_branch("foo", &options, &dry)
                .unwrap()
                .unwrap()
                .target_project,
            "home:alice:branches:custom".to_string()
        );
    }

    #[test]
    fn maintenance_branch_refuses_a_maintained_product_target_without_http() {
        // The target override is a write like any other: a
        // maintained product is refused live and dry-run alike,
        // before any request.
        let options = MaintenanceBranchOptions::new()
            .with_target_project("openSUSE:Leap:15.6:Update")
            .unwrap();
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintenance_branch("foo", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        let dry = DryRun::new(true);
        let err = client
            .maintenance_branch("foo", &options, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn maintenance_branch_without_credentials_fails_closed() {
        // Without credentials the client refuses at construction,
        // before any request.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, crate::auth::Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn maintained_instances_invalid_network_name_is_server_error() {
        // A report naming a project that is not a valid OBS name is
        // malformed, never a listing: the name would only fail later,
        // when reused.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo&dryrun=1",
            "<collection><package project=\"openSUSE:Leap:15.6:Update!\" package=\"foo\"><target project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:15.6:Update\" /></package></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintained_instances("foo", &MaintenanceBranchOptions::new())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_maintenance_branch_result_rejects_non_ok_and_missing_target() {
        assert!(
            parse_maintenance_branch_result(
                "<status code=\"error\"><summary>nope</summary></status>"
            )
            .is_none()
        );
        assert!(
            parse_maintenance_branch_result("<status code=\"ok\"><summary>Ok</summary></status>")
                .is_none()
        );
        assert!(parse_maintenance_branch_result("not xml").is_none());
    }

    #[test]
    fn parse_maintenance_branch_result_rejects_an_invalid_network_name() {
        // A target project that is not a valid OBS name is a
        // malformed response, never a result.
        assert!(parse_maintenance_branch_result(
            "<status code=\"ok\"><data name=\"target_project\">home:alice:branches:foo bar</data></status>"
        )
        .is_none());
        assert!(parse_maintenance_branch_result(
            "<status code=\"ok\"><data name=\"target_project\">home:alice:branches:OBS_Maintained:foo</data><data name=\"package\">foo/bar</data></status>"
        )
        .is_none());
    }

    #[test]
    fn parse_maintenance_branch_result_skips_nameless_and_self_closing_data() {
        // A nameless element and a self-closing element are skipped,
        // not fatal: the target project still parses.
        let parsed = parse_maintenance_branch_result(
            "<status code=\"ok\"><data>unlabelled</data><data name=\"target_package\"/><data name=\"target_project\">home:alice:branches:OBS_Maintained:foo</data></status>",
        )
        .unwrap();
        assert_eq!(
            parsed,
            MaintenanceBranchResult {
                target_project: "home:alice:branches:OBS_Maintained:foo".to_string(),
                target_package: None,
                source_project: None,
                source_package: None,
            }
        );
        // A self-closing target project carries no value, so the
        // result is still missing its target.
        assert!(
            parse_maintenance_branch_result(
                "<status code=\"ok\"><data name=\"target_project\"/></status>"
            )
            .is_none()
        );
    }

    /// The live-shaped create-incident response, as returned by
    /// the test instance: `<status code="ok">` with a `<data
    /// name="targetproject">`.
    const CREATE_INCIDENT_OK: &str = "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">openSUSE:Maintenance:1234</data></status>";

    #[test]
    fn create_incident_posts_message_and_reports_incident_project() {
        // openSUSE:Maintenance is the maintenance project itself:
        // no maintained-product refusal (the #977 carve-out
        // pattern) — the target IS the maintenance project.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/openSUSE:Maintenance?cmd=createmaintenanceincident",
            CREATE_INCIDENT_OK,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert_eq!(
            client
                .create_maintenance_incident(
                    Some("openSUSE:Maintenance"),
                    None,
                    Some("maintenance update"),
                    false,
                    &dry
                )
                .unwrap(),
            Some(MaintenanceIncidentResult {
                project: "openSUSE:Maintenance".to_string(),
                incident_project: "openSUSE:Maintenance:1234".to_string(),
            })
        );
        // The create is a POST with the message as the body, and it
        // carried the credentials.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/source/openSUSE:Maintenance?cmd=createmaintenanceincident"
        );
        assert_eq!(posted[0].1, "maintenance update");
        assert!(posted[0].2);
    }

    #[test]
    fn create_incident_noaccess_adds_the_query_param() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/openSUSE:Maintenance?cmd=createmaintenanceincident&noaccess=1",
            CREATE_INCIDENT_OK,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert_eq!(
            client
                .create_maintenance_incident(Some("openSUSE:Maintenance"), None, None, true, &dry)
                .unwrap(),
            Some(MaintenanceIncidentResult {
                project: "openSUSE:Maintenance".to_string(),
                incident_project: "openSUSE:Maintenance:1234".to_string(),
            })
        );
        // No message: the body is empty, like the other leaves.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].1, "");
    }

    #[test]
    fn create_incident_resolves_the_maintenance_project_when_unnamed() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/project/id?match=attribute%2F%40name%3D%27OBS%3AMaintenanceProject%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance\"/></collection>",
            )
            .with_post(
                "https://api.opensuse.org/source/openSUSE:Maintenance?cmd=createmaintenanceincident",
                CREATE_INCIDENT_OK,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert_eq!(
            client
                .create_maintenance_incident(None, None, Some("maintenance update"), false, &dry)
                .unwrap(),
            Some(MaintenanceIncidentResult {
                project: "openSUSE:Maintenance".to_string(),
                incident_project: "openSUSE:Maintenance:1234".to_string(),
            })
        );
        // The search ran first, then the create.
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn create_incident_uses_the_attribute_override_to_resolve_the_project() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/project/id?match=attribute%2F%40name%3D%27OBS%3ACustomMaintenance%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance\"/></collection>",
            )
            .with_post(
                "https://api.opensuse.org/source/openSUSE:Maintenance?cmd=createmaintenanceincident",
                CREATE_INCIDENT_OK,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert_eq!(
            client
                .create_maintenance_incident(
                    None,
                    Some("OBS:CustomMaintenance"),
                    Some("maintenance update"),
                    false,
                    &dry
                )
                .unwrap(),
            Some(MaintenanceIncidentResult {
                project: "openSUSE:Maintenance".to_string(),
                incident_project: "openSUSE:Maintenance:1234".to_string(),
            })
        );
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn create_incident_rejects_a_quoted_attribute_without_http() {
        // The attribute is interpolated into a single-quoted XPath
        // literal, so a quote or a backslash would break out of it.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        for attribute in ["OBS:Main'tenance", "OBS:Main\\tenance"] {
            let err = client
                .create_maintenance_incident(
                    None,
                    Some(attribute),
                    Some("maintenance update"),
                    false,
                    &dry,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_incident_rejects_project_combined_with_attribute() {
        // --attribute only resolves the project when --project is
        // absent; with both given the combination is refused
        // before any validation of the attribute itself, in
        // dry-run as well as live.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for dry in [DryRun::new(false), DryRun::new(true)] {
            let err = client
                .create_maintenance_incident(
                    Some("openSUSE:Maintenance"),
                    Some("OBS:CustomMaintenance"),
                    Some("maintenance update"),
                    false,
                    &dry,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.to_string().contains("--attribute"));
        }
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_incident_rejects_an_invalid_attribute_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = client
            .create_maintenance_incident(
                None,
                Some("no-colon"),
                Some("maintenance update"),
                false,
                &dry,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        // The attribute is validated before the dry-run guard, so a
        // bad attribute fails in dry-run too.
        let dry = DryRun::new(true);
        assert!(
            client
                .create_maintenance_incident(
                    None,
                    Some("no-colon"),
                    Some("maintenance update"),
                    false,
                    &dry,
                )
                .is_err()
        );
    }

    #[test]
    fn create_incident_dry_run_returns_none_and_touches_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        assert_eq!(
            client
                .create_maintenance_incident(
                    Some("openSUSE:Maintenance"),
                    None,
                    Some("maintenance update"),
                    false,
                    &dry
                )
                .unwrap(),
            None
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: create maintenance incident in openSUSE:Maintenance (unverified: dry-run does not check the project exists)"
            ]
        );
        // Unnamed with an attribute override in dry-run: no search
        // runs, and the plan names the attribute it would search by.
        let dry = DryRun::new(true);
        assert_eq!(
            client
                .create_maintenance_incident(
                    None,
                    Some("OBS:CustomMaintenance"),
                    Some("maintenance update"),
                    false,
                    &dry
                )
                .unwrap(),
            None
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: create maintenance incident in the maintenance project (attribute OBS:CustomMaintenance; unverified: dry-run does not search for it)"
            ]
        );
        // Unnamed in dry-run: no search runs, and the plan says the
        // target is unverified.
        let dry = DryRun::new(true);
        assert_eq!(
            client
                .create_maintenance_incident(None, None, Some("maintenance update"), false, &dry)
                .unwrap(),
            None
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: create maintenance incident in the maintenance project (unverified: dry-run does not search for it)"
            ]
        );
    }

    #[test]
    fn create_incident_rejects_an_invalid_project_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = client
            .create_maintenance_incident(
                Some("openSUSE:Maintenance!"),
                None,
                Some("maintenance update"),
                false,
                &dry,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_incident_without_credentials_fails_closed() {
        // Without credentials the client refuses at construction,
        // before any request.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, crate::auth::Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn create_incident_unexpected_response_is_a_server_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/openSUSE:Maintenance?cmd=createmaintenanceincident",
            "not xml",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = client
            .create_maintenance_incident(
                Some("openSUSE:Maintenance"),
                None,
                Some("maintenance update"),
                false,
                &dry,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // An ok status without the incident project is just as
        // unexpected.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/openSUSE:Maintenance?cmd=createmaintenanceincident",
            "<status code=\"ok\"><summary>Ok</summary></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_maintenance_incident(
                Some("openSUSE:Maintenance"),
                None,
                Some("maintenance update"),
                false,
                &dry,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_create_maintenance_incident_result_rejects_non_ok_and_missing_target() {
        assert!(
            parse_create_maintenance_incident_result(
                "<status code=\"error\"><summary>nope</summary></status>"
            )
            .is_none()
        );
        assert!(
            parse_create_maintenance_incident_result(
                "<status code=\"ok\"><summary>Ok</summary></status>"
            )
            .is_none()
        );
        assert!(parse_create_maintenance_incident_result("not xml").is_none());
    }

    #[test]
    fn parse_create_maintenance_incident_result_rejects_an_invalid_network_name() {
        // An incident project that is not a valid OBS name is a
        // malformed response, never a result.
        assert!(parse_create_maintenance_incident_result(
            "<status code=\"ok\"><data name=\"targetproject\">openSUSE:Maintenance:12 34</data></status>"
        )
        .is_none());
    }

    #[test]
    fn parse_create_maintenance_incident_result_trims_the_target() {
        // osc strips the value; a padded response still parses —
        // without the trim it would fail validation after the
        // server already created the incident, and a retry would
        // open a duplicate.
        let parsed = parse_create_maintenance_incident_result(
            "<status code=\"ok\"><data name=\"targetproject\"> openSUSE:Maintenance:1234 </data></status>",
        )
        .unwrap();
        assert_eq!(parsed.incident_project, "openSUSE:Maintenance:1234");
    }

    #[test]
    fn parse_create_maintenance_incident_result_skips_nameless_and_self_closing_data() {
        // A nameless element, a self-closing element, and an
        // unrelated element are skipped, not fatal: the incident
        // project still parses.
        let parsed = parse_create_maintenance_incident_result(
            "<status code=\"ok\"><data>unlabelled</data><data name=\"other\">x</data><data name=\"targetproject\"/><data name=\"targetproject\">openSUSE:Maintenance:1234</data></status>",
        )
        .unwrap();
        assert_eq!(parsed.incident_project, "openSUSE:Maintenance:1234");
        // A self-closing target project carries no value, so the
        // result is still missing its target.
        assert!(
            parse_create_maintenance_incident_result(
                "<status code=\"ok\"><data name=\"targetproject\"/></status>"
            )
            .is_none()
        );
    }

    #[test]
    fn maintenance_branch_permission_denied_names_update_fallback() {
        // A permission denial on the maintenance branch names the
        // `:Update` fallback: branch the package from the `:Update`
        // project instead.
        let http = FakeHttp::new().with_post_error(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo",
            ErrorKind::AuthFailed,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.to_string()
                .contains("branch the package from the :Update project instead"),
            "error names the :Update fallback: {err}",
        );
    }

    #[test]
    fn maintenance_branch_ambiguous_post_keeps_may_have_applied() {
        // An unsigned Signature POST answered 503 is ambiguous:
        // the maintenance caller must preserve the signal and
        // status instead of remapping it to a permission denial
        // naming the :Update fallback.
        let http = FakeHttp::new().with_post_error_status_may_have_applied(
            "https://api.opensuse.org/source?cmd=branch&attribute=OBS%3AMaintained&update_project_attribute=OBS%3AUpdateProject&package=foo",
            ErrorKind::AuthFailed,
            503,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.status(), Some(503));
        assert!(
            err.may_have_applied(),
            "the ambiguous POST signal survives the maintenance caller: {err}"
        );
        assert!(
            !err.to_string().contains(":Update project instead"),
            "an ambiguous failure is not a permission denial: {err}"
        );
    }

    #[test]
    fn maintained_product_target_refusal_names_the_operation() {
        // A name the predicate matches is refused without a server
        // read: no canned response exists, so any lookup would
        // fail the test.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for project in ["openSUSE:Leap:15.6:Update", "openSUSE:Maintenance:1234"] {
            let err = refuse_maintained_product_target(
                &client,
                project,
                "upload-file",
                &DryRun::new(false),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
            assert!(err.to_string().contains(project));
            assert!(err.to_string().contains("upload-file"));
        }
        assert!(http.get_calls().is_empty());
        // A `home:` project needs no lookup either, and a plain
        // project is allowed when the lookup finds no maintainer.
        let http = FakeHttp::new().with_get(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
            "<collection matches=\"0\"></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_maintained_product_target(&client, "home:alice", "commit", &DryRun::new(false),)
                .is_ok()
        );
        assert!(
            refuse_maintained_product_target(
                &client,
                "openSUSE:Factory",
                "commit",
                &DryRun::new(false),
            )
            .is_ok()
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn maintained_product_target_refused_by_attribute_lookup() {
        // Leap 16 has no `:Update` project, so the name predicate
        // misses it - but the server's maintenance attribute
        // maintains it, so the guard refuses it anyway, naming the
        // maintainer.
        let http = FakeHttp::new().with_get(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Leap:16.0"),
            "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_maintained_product_target(
            &client,
            "openSUSE:Leap:16.0",
            "branch-package",
            &DryRun::new(false),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(err.to_string().contains("openSUSE:Leap:16.0"));
        assert!(err.to_string().contains("openSUSE:Maintenance:1234"));
        assert!(err.to_string().contains("branch-package"));
    }

    #[test]
    fn maintained_product_target_lookup_failure_fails_closed() {
        // A failed lookup is an error, never an allow, in a live
        // run: the guard cannot prove the target unmaintained.
        let http = FakeHttp::new().with_get_error(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
            ErrorKind::ServerError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_maintained_product_target(
            &client,
            "openSUSE:Factory",
            "commit",
            &DryRun::new(false),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn maintained_product_target_dry_run_falls_back_when_lookup_fails() {
        // In dry-run the guard is a preview, not an enforcement
        // point: planning needs no server, so a lookup that fails
        // falls back to the name decision instead of failing the
        // plan — but the plan records the gap, so it does not
        // promise a write live would refuse. A later live run
        // re-checks with the lookup.
        let http = FakeHttp::new().with_get_error(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
            ErrorKind::ServerError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        assert!(
            refuse_maintained_product_target(&client, "openSUSE:Factory", "commit", &dry,).is_ok()
        );
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] unverified: could not check whether openSUSE:Factory is a maintained product (maintenance lookup failed); live may refuse this write".to_string()]
        );
    }

    #[test]
    fn maintained_product_target_dry_run_consults_lookup_when_it_runs() {
        // The fallback is only for a lookup that cannot run: when
        // the server answers, the dry-run plan refuses a maintained
        // product like the live path would.
        let http = FakeHttp::new().with_get(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Leap:16.0"),
            "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_maintained_product_target(
            &client,
            "openSUSE:Leap:16.0",
            "branch-package",
            &DryRun::new(true),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(err.to_string().contains("openSUSE:Maintenance:1234"));
    }

    #[test]
    fn maintained_product_target_transport_failure_fails_closed() {
        // A transport failure fails closed, including on the
        // Gitea-fork route: both Gitea composites
        // write to OBS after the guard (the fork POST, the
        // target-project creation, the package creation), so a
        // lookup that cannot run must refuse — a transient outage
        // at guard time that recovers before the POST would
        // otherwise let an attribute-maintained target through.
        let http = FakeHttp::new().with_get_error(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
            ErrorKind::NetworkError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_maintained_product_target(
            &client,
            "openSUSE:Factory",
            "commit",
            &DryRun::new(false),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn maintained_product_target_gitea_fork_fails_closed_on_non_transport_errors() {
        // A server error or auth failure fails closed on the
        // Gitea-fork route like every other route — and so does a
        // transport failure (see
        // maintained_product_target_transport_failure_fails_closed).
        for kind in [ErrorKind::ServerError, ErrorKind::AuthFailed] {
            let http = FakeHttp::new().with_get_error(
                &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
                kind,
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = refuse_maintained_product_target(
                &client,
                "openSUSE:Factory",
                "branch create",
                &DryRun::new(false),
            )
            .unwrap_err();
            assert_eq!(err.kind(), kind);
        }
    }

    #[test]
    fn maintained_product_target_git_backed_fails_closed_without_credentials() {
        // Without OBS credentials the client refuses at
        // construction, before the guard runs. A `home:` project
        // is still allowed - it is never a maintained product.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, crate::auth::Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_maintained_product_target(&client, "home:alice", "commit", &DryRun::new(false),)
                .is_ok()
        );
    }

    #[test]
    fn maintained_product_target_git_backed_fails_closed_live_and_plans_in_dry_run() {
        // A git-backed commit fails closed on any lookup failure,
        // live: a transport failure, a server error, and an auth
        // failure all error rather than falling back. In dry-run
        // it plans from the name instead: planning needs no
        // server, and a later live run re-checks with the lookup.
        for kind in [
            ErrorKind::NetworkError,
            ErrorKind::ServerError,
            ErrorKind::AuthFailed,
        ] {
            let http = FakeHttp::new().with_get_error(
                &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
                kind,
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = refuse_maintained_product_target(
                &client,
                "openSUSE:Factory",
                "commit",
                &DryRun::new(false),
            )
            .unwrap_err();
            assert_eq!(err.kind(), kind);
            assert!(
                refuse_maintained_product_target(
                    &client,
                    "openSUSE:Factory",
                    "commit",
                    &DryRun::new(true),
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn maintained_product_target_git_backed_dry_run_plans_with_an_empty_lookup() {
        // Dry-run planning with an empty maintenance lookup
        // plans from the lookup instead of erroring — only the
        // live run fails closed.
        let http = FakeHttp::new().with_maintenance_search_empty("openSUSE:Factory");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_maintained_product_target(
                &client,
                "openSUSE:Factory",
                "commit",
                &DryRun::new(true),
            )
            .is_ok()
        );
    }

    #[test]
    fn maintained_product_target_auth_failure_fails_closed() {
        // A lookup the server rejects is an error, never an allow:
        // the guard cannot prove the target unmaintained.
        let http = FakeHttp::new().with_get_error(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
            ErrorKind::AuthFailed,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_maintained_product_target(
            &client,
            "openSUSE:Factory",
            "commit",
            &DryRun::new(false),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
    }

    #[test]
    fn maintained_product_target_timeout_fails_closed() {
        // A timeout is a distinct kind from a transport failure:
        // the server may be slow rather than down, so the write
        // could still land - it fails closed, never falls back.
        let http = FakeHttp::new().with_get_error(
            &FakeHttp::maintenance_search_url("https://api.opensuse.org", "openSUSE:Factory"),
            ErrorKind::Timeout,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_maintained_product_target(
            &client,
            "openSUSE:Factory",
            "commit",
            &DryRun::new(false),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
    }

    #[test]
    fn maintained_product_target_decides_from_the_name_with_an_empty_lookup() {
        // The guard decides from the name alone when the lookup
        // finds nothing: a name the predicate matches is still
        // refused, and a later live run re-checks with the lookup.
        let http = FakeHttp::new().with_maintenance_search_empty("openSUSE:Factory");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_maintained_product_target(
                &client,
                "openSUSE:Factory",
                "commit",
                &DryRun::new(false),
            )
            .is_ok()
        );
        let err = refuse_maintained_product_target(
            &client,
            "openSUSE:Leap:15.6:Update",
            "commit",
            &DryRun::new(false),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
    }

    #[test]
    fn devel_write_guard_opt_in_is_literal_one_only() {
        assert!(devel_write_guard_enabled_from(Some("1")));
        assert!(!devel_write_guard_enabled_from(None));
        assert!(!devel_write_guard_enabled_from(Some("")));
        assert!(!devel_write_guard_enabled_from(Some("true")));
        assert!(!devel_write_guard_enabled_from(Some("0")));
    }

    #[test]
    fn devel_write_guard_opt_in_resolves_real_first_then_dotenv() {
        // The guard reads the merged snapshot (`snapshot_env`):
        // the `.env` value opts in when the real environment
        // leaves the variable unset, and the real value wins
        // when it sets one. The merge itself is `merge_snapshot`,
        // the function `snapshot_env` merges with — the test
        // pins the resolution through it, never the
        // process-global dotenv cache.
        use crate::auth::merge_snapshot;
        use std::collections::HashMap;
        let names = [DEVEL_WRITE_GUARD_VAR];
        let merged = merge_snapshot(
            &names,
            &HashMap::new(),
            &HashMap::from([(DEVEL_WRITE_GUARD_VAR.to_string(), "1".to_string())]),
        );
        assert!(devel_write_guard_enabled_from(
            merged.get(DEVEL_WRITE_GUARD_VAR).map(String::as_str)
        ));
        let merged = merge_snapshot(
            &names,
            &HashMap::from([(DEVEL_WRITE_GUARD_VAR.to_string(), "0".to_string())]),
            &HashMap::from([(DEVEL_WRITE_GUARD_VAR.to_string(), "1".to_string())]),
        );
        assert!(!devel_write_guard_enabled_from(
            merged.get(DEVEL_WRITE_GUARD_VAR).map(String::as_str)
        ));
    }

    #[test]
    fn devel_project_target_refusal_names_each_guarded_operation() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_refusal_names_each_guarded_operation_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `devel_project_target_refusal_names_each_guarded_operation`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_refusal_names_each_guarded_operation_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The refusal names the leaf it refused, so the caller
        // knows which operation was refused.
        for operation in [
            "commit",
            "upload-file",
            "copy-package",
            "delete-file",
            "delete-package",
            "delete-link",
            "set-package-meta",
            "update-package-meta-from-spec",
            "undelete-package",
            "detach-branch",
            "set-devel-project",
            "link-package",
            "branch-package",
            "repair-link",
            "set-link-rev",
            "aggregate-package",
            "link-to-branch",
            "maintainer-add",
            "maintainer-delete",
            "set-bugowner",
        ] {
            let http = FakeHttp::new().with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = refuse_devel_project_target(
                &client,
                "devel:languages:python",
                "foo",
                operation,
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
            assert!(err.to_string().contains(operation));
            // The refusal names the bypass flag the leaf takes:
            // --bypass-devel-guard where force means something
            // else, --force everywhere else.
            let flag = if matches!(
                operation,
                "delete-package"
                    | "branch-package"
                    | "link-package"
                    | "maintainer-add"
                    | "maintainer-delete"
                    | "set-bugowner"
            ) {
                "--bypass-devel-guard"
            } else {
                "--force"
            };
            assert!(
                err.to_string().contains(&format!("pass {flag}")),
                "{operation} refusal must name {flag}: {err}"
            );
        }
    }

    #[test]
    fn devel_project_target_guard_off_by_default() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_guard_off_by_default_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "0"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `devel_project_target_guard_off_by_default`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_guard_off_by_default_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // Guard off: a devel-project target writes, with no HTTP
        // at all — the lookup never runs.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_devel_project_target(
                &client,
                "devel:languages:python",
                "foo",
                "commit",
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn devel_project_target_refused_when_guard_on() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_refused_when_guard_on_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `devel_project_target_refused_when_guard_on`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_refused_when_guard_on_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_devel_project_target(
            &client,
            "devel:languages:python",
            "foo",
            "commit",
            DevelGuardBypass::Enforce,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("devel:languages:python"));
        assert!(err.to_string().contains("commit"));
        assert!(err.to_string().contains("--force"));
    }

    #[test]
    fn devel_project_target_renamed_devel_package_refused_factory_name_allowed() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_renamed_devel_package_refused_factory_name_allowed_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `devel_project_target_renamed_devel_package_refused_factory_name_allowed`:
    /// the guard reads its opt-in from the process environment.
    /// Run directly it does nothing.
    #[test]
    fn devel_project_target_renamed_devel_package_refused_factory_name_allowed_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // Factory `foo` records its devel as the renamed
        // `devel:languages:python/python-foo`: writing the devel
        // package itself is refused even though no Factory
        // package carries the devel name, and writing the Factory
        // name into the devel project is a different package, so
        // it is allowed.
        let search_url = FakeHttp::devel_package_search_url(
            "https://api.opensuse.org",
            "devel:languages:python",
            "python-foo",
        );
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/python-foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"/></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_devel_project_target(
            &client,
            "devel:languages:python",
            "python-foo",
            "commit",
            DevelGuardBypass::Enforce,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("python-foo"), "error: {err}");

        let search_url = FakeHttp::devel_package_search_url(
            "https://api.opensuse.org",
            "devel:languages:python",
            "foo",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_devel_project_target(
                &client,
                "devel:languages:python",
                "foo",
                "commit",
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
    }

    #[test]
    fn devel_project_target_stale_git_index_entry_does_not_refuse() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_stale_git_index_entry_does_not_refuse_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `devel_project_target_stale_git_index_entry_does_not_refuse`:
    /// the guard reads its opt-in from the process environment.
    /// Run directly it does nothing.
    #[test]
    fn devel_project_target_stale_git_index_entry_does_not_refuse_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The git index still maps Factory `foo` to
        // `devel:languages:python`, but the package meta records
        // `devel:languages:ruby/foo`: the meta-first record
        // supersedes the stale index entry the reverse search
        // unions in, so writing `devel:languages:python/foo` is
        // allowed.
        let search_url = FakeHttp::devel_package_search_url(
            "https://api.opensuse.org",
            "devel:languages:python",
            "foo",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:ruby\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_devel_project_target(
                &client,
                "devel:languages:python",
                "foo",
                "commit",
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
    }

    #[test]
    fn devel_project_target_force_bypasses() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_force_bypasses_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `devel_project_target_force_bypasses`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_force_bypasses_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_devel_project_target(
                &client,
                "devel:languages:python",
                "foo",
                "upload-file",
                DevelGuardBypass::Bypass,
            )
            .is_ok()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn devel_project_target_home_target_allowed() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_home_target_allowed_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `devel_project_target_home_target_allowed`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_home_target_allowed_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // A home project is never a guard target, even when it is
        // recorded as the package's devel project — the lookup
        // never runs.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_devel_project_target(
                &client,
                "home:alice",
                "foo",
                "commit",
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn devel_project_target_other_project_allowed() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_other_project_allowed_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `devel_project_target_other_project_allowed`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_other_project_allowed_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let search_url =
            FakeHttp::devel_package_search_url("https://api.opensuse.org", "devel:tools", "foo");
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_devel_project_target(
                &client,
                "devel:tools",
                "foo",
                "commit",
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
    }

    #[test]
    fn devel_project_target_no_devel_mapping_allowed() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_no_devel_mapping_allowed_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `devel_project_target_no_devel_mapping_allowed`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_no_devel_mapping_allowed_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // A package with no devel mapping in Factory (or not in
        // Factory at all) has nothing to protect.
        let search_url = FakeHttp::devel_package_search_url(
            "https://api.opensuse.org",
            "devel:languages:python",
            "foo",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            refuse_devel_project_target(
                &client,
                "devel:languages:python",
                "foo",
                "commit",
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
    }

    #[test]
    fn devel_project_target_lookup_failure_is_error() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_lookup_failure_is_error_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `devel_project_target_lookup_failure_is_error`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_lookup_failure_is_error_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // Any failed lookup other than a 404 stays an error, never
        // a silent allow.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            ErrorKind::ServerError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = refuse_devel_project_target(
            &client,
            "devel:languages:python",
            "foo",
            "commit",
            DevelGuardBypass::Enforce,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn devel_project_target_implausible_target_skips_the_guard() {
        run_test_in_subprocess(
            "obs::maintenance::tests::devel_project_target_implausible_target_skips_the_guard_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `devel_project_target_implausible_target_skips_the_guard`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn devel_project_target_implausible_target_skips_the_guard_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // A target that cannot be a devel project never reaches
        // the guard: no Factory lookup runs even with the guard on,
        // so the fake answers nothing and any lookup would fail the
        // test as a transport error.
        for project in [
            "home:alice",
            "branches:openSUSE:Factory",
            "openSUSE:Factory:Staging",
            "openSUSE:Factory:Staging:A",
            "openSUSE:Leap:15.6",
            "openSUSE:Leap:15.6:Update",
            "openSUSE:Backports:SLE-15-SP6",
            "openSUSE:Maintenance:1234",
        ] {
            let http = FakeHttp::new();
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert!(
                refuse_devel_project_target(
                    &client,
                    project,
                    "foo",
                    "commit",
                    DevelGuardBypass::Enforce,
                )
                .is_ok(),
                "implausible target {project} must skip the guard"
            );
            assert!(http.get_calls().is_empty());
        }
    }

    /// The incident project every patchinfo test reads: the
    /// credentialed project listing and the patchinfo POSTs all
    /// carry it.
    const PATCHINFO_PROJECT: &str = "openSUSE:Maintenance:1234";
    /// The credentialed project listing for the patchinfo tests.
    const PATCHINFO_LIST_URL: &str = "https://api.opensuse.org/source/openSUSE:Maintenance:1234";
    /// The create POST with no existing patchinfo.
    const PATCHINFO_CREATE_URL: &str = "https://api.opensuse.org/source/openSUSE:Maintenance:1234?cmd=createpatchinfo&name=patchinfo";
    /// The create POST forcing a re-create of the existing one.
    const PATCHINFO_CREATE_FORCE_URL: &str = "https://api.opensuse.org/source/openSUSE:Maintenance:1234?cmd=createpatchinfo&name=patchinfo&force=1";
    /// The force re-create POST when the existing patchinfo
    /// package is named `_patchinfo`.
    const PATCHINFO_CREATE_FORCE_UNDERSCORE_URL: &str = "https://api.opensuse.org/source/openSUSE:Maintenance:1234?cmd=createpatchinfo&name=_patchinfo&force=1";
    /// The update POST for the patchinfo package.
    const PATCHINFO_UPDATE_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Maintenance:1234/patchinfo?cmd=updatepatchinfo";
    /// The server's create acknowledgement: the leaf ignores the
    /// POST body, so the shape is incidental.
    const PATCHINFO_OK: &str = "<status code=\"ok\"><summary>Ok</summary></status>";
    /// The PTF project the PTF patchinfo tests read: bug 284686,
    /// the wiki's example number.
    const PATCHINFO_PTF_PROJECT: &str = "PTF:284686";
    /// The credentialed project listing for the PTF tests.
    const PATCHINFO_PTF_LIST_URL: &str = "https://api.opensuse.org/source/PTF:284686";
    /// The create POST with no existing patchinfo, in the PTF project.
    const PATCHINFO_PTF_CREATE_URL: &str =
        "https://api.opensuse.org/source/PTF:284686?cmd=createpatchinfo&name=patchinfo";
    /// The update POST for the patchinfo package, in the PTF project.
    const PATCHINFO_PTF_UPDATE_URL: &str =
        "https://api.opensuse.org/source/PTF:284686/patchinfo?cmd=updatepatchinfo";

    /// A directory listing naming `names`, in order.
    fn directory_of(names: &[&str]) -> String {
        let entries: Vec<String> = names
            .iter()
            .map(|name| format!("<entry name=\"{name}\"/>"))
            .collect();
        format!("<directory>{}</directory>", entries.join(""))
    }

    /// A live-mode client with credentials for the patchinfo
    /// tests.
    fn patchinfo_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    #[test]
    fn patchinfo_create_creates_patchinfo_when_none_exists() {
        let http = FakeHttp::new()
            .with_get_sequence(
                PATCHINFO_LIST_URL,
                &[&directory_of(&["foo"]), &directory_of(&["patchinfo"])],
            )
            .with_post(PATCHINFO_CREATE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let created = client
            .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
            .unwrap();
        assert_eq!(created, Some("patchinfo".to_string()));
        // The probe is the credentialed project listing, not the
        // public route: both reads carry credentials.
        let gets = http.get_calls();
        assert_eq!(
            gets,
            vec![
                (PATCHINFO_LIST_URL.to_string(), true),
                (PATCHINFO_LIST_URL.to_string(), true),
            ]
        );
        // One POST, the create shape, empty body.
        assert_eq!(
            http.post_calls(),
            vec![(PATCHINFO_CREATE_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn patchinfo_create_with_force_recreates_the_existing_one() {
        let http = FakeHttp::new()
            .with_get_sequence(
                PATCHINFO_LIST_URL,
                &[
                    &directory_of(&["patchinfo", "foo"]),
                    &directory_of(&["patchinfo", "foo"]),
                ],
            )
            .with_post(PATCHINFO_CREATE_FORCE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let created = client
            .patchinfo_create(PATCHINFO_PROJECT, true, &DryRun::new(false))
            .unwrap();
        assert_eq!(created, Some("patchinfo".to_string()));
        assert_eq!(
            http.post_calls(),
            vec![(PATCHINFO_CREATE_FORCE_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn patchinfo_create_with_force_recreates_the_existing_underscore_one() {
        let http = FakeHttp::new()
            .with_get_sequence(
                PATCHINFO_LIST_URL,
                &[
                    &directory_of(&["_patchinfo", "foo"]),
                    &directory_of(&["_patchinfo", "foo"]),
                ],
            )
            .with_post(PATCHINFO_CREATE_FORCE_UNDERSCORE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let created = client
            .patchinfo_create(PATCHINFO_PROJECT, true, &DryRun::new(false))
            .unwrap();
        assert_eq!(created, Some("_patchinfo".to_string()));
        assert_eq!(
            http.post_calls(),
            vec![(
                PATCHINFO_CREATE_FORCE_UNDERSCORE_URL.to_string(),
                String::new(),
                true
            )]
        );
    }

    #[test]
    fn patchinfo_create_without_force_refuses_an_existing_patchinfo() {
        let http =
            FakeHttp::new().with_get(PATCHINFO_LIST_URL, &directory_of(&["patchinfo", "foo"]));
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn patchinfo_create_refuses_several_patchinfo_packages() {
        let http = FakeHttp::new().with_get(
            PATCHINFO_LIST_URL,
            &directory_of(&["patchinfo", "_patchinfo", "foo"]),
        );
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn patchinfo_create_post_create_zero_matches_is_a_server_error() {
        let http = FakeHttp::new()
            .with_get_sequence(
                PATCHINFO_LIST_URL,
                &[&directory_of(&["foo"]), &directory_of(&["foo"])],
            )
            .with_post(PATCHINFO_CREATE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn patchinfo_create_post_create_several_matches_is_a_server_error() {
        let http = FakeHttp::new()
            .with_get_sequence(
                PATCHINFO_LIST_URL,
                &[
                    &directory_of(&["foo"]),
                    &directory_of(&["patchinfo", "_patchinfo"]),
                ],
            )
            .with_post(PATCHINFO_CREATE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn patchinfo_create_server_400_is_invalid_input() {
        // The live server answers a raced create (the patchinfo
        // appeared between probe and POST) with 400
        // `patchinfo_file_exists`. The canned error carries the
        // recorded status, so the test pins the server's answer;
        // the 400→InvalidInput mapping itself lives in the http
        // status test (`status_codes_map_to_the_right_action`).
        let http = FakeHttp::new()
            .with_get(PATCHINFO_LIST_URL, &directory_of(&["foo"]))
            .with_post_error_status(PATCHINFO_CREATE_URL, ErrorKind::InvalidInput, 400);
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_create(PATCHINFO_PROJECT, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.status(), Some(400));
    }

    #[test]
    fn patchinfo_update_updates_the_patchinfo_package() {
        let http = FakeHttp::new()
            .with_get(PATCHINFO_LIST_URL, &directory_of(&["patchinfo", "foo"]))
            .with_post(PATCHINFO_UPDATE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let updated = client
            .patchinfo_update(PATCHINFO_PROJECT, "patchinfo", &DryRun::new(false))
            .unwrap();
        assert_eq!(updated, Some("patchinfo".to_string()));
        assert_eq!(
            http.post_calls(),
            vec![(PATCHINFO_UPDATE_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn patchinfo_update_absent_package_is_not_found() {
        let http = FakeHttp::new().with_get(PATCHINFO_LIST_URL, &directory_of(&["foo"]));
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_update(PATCHINFO_PROJECT, "patchinfo", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn patchinfo_update_server_404_is_not_found() {
        // The canned error carries the recorded status, so the
        // test pins the server's answer; the 404→NotFound mapping
        // itself lives in the http status test
        // (`status_codes_map_to_the_right_action`).
        let http = FakeHttp::new()
            .with_get(PATCHINFO_LIST_URL, &directory_of(&["patchinfo", "foo"]))
            .with_post_error_status(PATCHINFO_UPDATE_URL, ErrorKind::NotFound, 404);
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_update(PATCHINFO_PROJECT, "patchinfo", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.status(), Some(404));
    }

    #[test]
    fn patchinfo_update_present_non_patchinfo_package_server_404_is_not_found() {
        // The live server answers a present package that carries
        // no patchinfo with 404 `patchinfo_not_found`: the
        // generic status mapping carries it as NotFound, not
        // InvalidInput. The canned error carries the recorded
        // status, so the test pins the server's answer.
        let update_url = "https://api.opensuse.org/source/openSUSE:Maintenance:1234/plainpkg?cmd=updatepatchinfo";
        let http = FakeHttp::new()
            .with_get(PATCHINFO_LIST_URL, &directory_of(&["plainpkg"]))
            .with_post_error_status(update_url, ErrorKind::NotFound, 404);
        let client = patchinfo_client(&http);
        let err = client
            .patchinfo_update(PATCHINFO_PROJECT, "plainpkg", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.status(), Some(404));
    }

    #[test]
    fn patchinfo_dry_run_plans_with_zero_http() {
        // The dry-run check answers before the probe, with no I/O.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::default();
        assert_eq!(
            client
                .patchinfo_create(PATCHINFO_PROJECT, false, &dry_run)
                .unwrap(),
            None
        );
        assert_eq!(
            client
                .patchinfo_update(PATCHINFO_PROJECT, "patchinfo", &dry_run)
                .unwrap(),
            None
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: create patchinfo in openSUSE:Maintenance:1234 (unverified: dry-run does not list packages)".to_string(),
                "[dry-run] would: update patchinfo for openSUSE:Maintenance:1234/patchinfo (unverified: dry-run does not list packages)".to_string(),
            ]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn patchinfo_matches_only_exact_patchinfo_packages() {
        // A longer name that merely starts with either is a
        // different package: `patchinfo-foo` must not count as
        // the existing patchinfo.
        assert_eq!(
            patchinfo_matches(&[
                "patchinfo".to_string(),
                "_patchinfo".to_string(),
                "patchinfo-foo".to_string(),
                "_patchinfo-foo".to_string(),
                "foo".to_string(),
            ]),
            vec!["patchinfo".to_string(), "_patchinfo".to_string()]
        );
    }

    #[test]
    fn patchinfo_dry_run_plan_encodes_force() {
        // Create with and without --force must preview
        // differently: the live behavior differs (AlreadyExists
        // vs force=1 re-create), so the plan — text and JSON
        // alike — must carry the flag.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::default();
        assert_eq!(
            client
                .patchinfo_create(PATCHINFO_PROJECT, true, &dry_run)
                .unwrap(),
            None
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create patchinfo in openSUSE:Maintenance:1234 (unverified: dry-run does not list packages; force)"
                .to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn patchinfo_create_without_credentials_is_a_missing_credentials_error() {
        // Without credentials the client refuses at construction,
        // before any request.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, crate::auth::Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn patchinfo_create_creates_patchinfo_in_ptf_project() {
        let http = FakeHttp::new()
            .with_get_sequence(
                PATCHINFO_PTF_LIST_URL,
                &[&directory_of(&["foo"]), &directory_of(&["patchinfo"])],
            )
            .with_post(PATCHINFO_PTF_CREATE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let created = client
            .patchinfo_create(PATCHINFO_PTF_PROJECT, false, &DryRun::new(false))
            .unwrap();
        assert_eq!(created, Some("patchinfo".to_string()));
        // The probe is the credentialed project listing, not the
        // public route: both reads carry credentials.
        let gets = http.get_calls();
        assert_eq!(
            gets,
            vec![
                (PATCHINFO_PTF_LIST_URL.to_string(), true),
                (PATCHINFO_PTF_LIST_URL.to_string(), true),
            ]
        );
        // One POST, the create shape, empty body.
        assert_eq!(
            http.post_calls(),
            vec![(PATCHINFO_PTF_CREATE_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn patchinfo_update_updates_patchinfo_in_ptf_project() {
        let http = FakeHttp::new()
            .with_get(PATCHINFO_PTF_LIST_URL, &directory_of(&["patchinfo"]))
            .with_post(PATCHINFO_PTF_UPDATE_URL, PATCHINFO_OK);
        let client = patchinfo_client(&http);
        let updated = client
            .patchinfo_update(PATCHINFO_PTF_PROJECT, "patchinfo", &DryRun::new(false))
            .unwrap();
        assert_eq!(updated, Some("patchinfo".to_string()));
        assert_eq!(
            http.post_calls(),
            vec![(PATCHINFO_PTF_UPDATE_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn patchinfo_scope_guard_refuses_non_patchinfo_projects() {
        let http = FakeHttp::new().with_maintenance_search_empty("openSUSE:Factory");
        let client = patchinfo_client(&http);
        // The guard runs identically for both leaves: the scope check
        // precedes the dry-run plan and the probe. A name the predicate
        // matches is refused without a read; any other name costs the
        // guard one attribute lookup per leaf.
        for project in ["openSUSE:Leap:15.6:Update", "openSUSE:Maintenance"] {
            for leaf in ["create", "update"] {
                let err = match leaf {
                    "create" => client
                        .patchinfo_create(project, false, &DryRun::new(false))
                        .unwrap_err(),
                    _ => client
                        .patchinfo_update(project, "patchinfo", &DryRun::new(false))
                        .unwrap_err(),
                };
                assert_eq!(
                    err.kind(),
                    ErrorKind::MaintainedProductWrite,
                    "{project} must keep the maintained-product refusal for {leaf}"
                );
            }
        }
        for project in ["home:alice", "openSUSE:Factory"] {
            for leaf in ["create", "update"] {
                let err = match leaf {
                    "create" => client
                        .patchinfo_create(project, false, &DryRun::new(false))
                        .unwrap_err(),
                    _ => client
                        .patchinfo_update(project, "patchinfo", &DryRun::new(false))
                        .unwrap_err(),
                };
                assert_eq!(
                    err.kind(),
                    ErrorKind::InvalidInput,
                    "{project} is out of scope for the {leaf} leaf"
                );
            }
        }
        let err = client
            .patchinfo_create("foo/bar", false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // One guard lookup per leaf for openSUSE:Factory; the
        // home: and predicate-matching projects read nothing.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    FakeHttp::maintenance_search_url(
                        "https://api.opensuse.org",
                        "openSUSE:Factory"
                    ),
                    true
                ),
                (
                    FakeHttp::maintenance_search_url(
                        "https://api.opensuse.org",
                        "openSUSE:Factory"
                    ),
                    true
                )
            ]
        );
        assert!(http.post_calls().is_empty());
    }
    #[test]
    fn maintenance_hand_scans_do_not_judge_hidden_markup() {
        // A package row hidden in a comment is not a row, and a
        // nested package reads as the outer row whole.
        let instances = parse_maintained_instances(
            "<collection><!-- <package project=\"hidden\" package=\"foo\"><target project=\"home:alice\" package=\"foo\"/></package> --><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"><target project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo.openSUSE:Leap:15.6:Update\"/></package></collection>",
        )
        .expect("one real instance");
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0].source_project, "openSUSE:Leap:15.6:Update");
        // A devel/target pair hidden in a comment does not make a
        // duplicate, and a real duplicate target fails closed.
        assert!(parse_maintained_instances(
            "<collection><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"><!-- <target project=\"home:hidden\" package=\"foo\"/> --><target project=\"home:alice\" package=\"foo\"/></package></collection>"
        )
        .is_some());
        assert!(parse_maintained_instances(
            "<collection><package project=\"openSUSE:Leap:15.6:Update\" package=\"foo\"><target project=\"home:alice\" package=\"foo\"/><target project=\"home:bob\" package=\"foo\"/></package></collection>"
        )
        .is_none());
        // Data hidden in a comment or CDATA is not a result, and a
        // duplicate name attribute is malformed, not first-wins.
        assert!(parse_maintenance_branch_result(
            "<status code=\"ok\"><!-- <data name=\"target_project\">home:hidden</data> --></status>"
        )
        .is_none());
        assert!(parse_create_maintenance_incident_result(
            "<status code=\"ok\"><![CDATA[<data name=\"targetproject\">openSUSE:Maintenance:1</data>]]></status>"
        )
        .is_none());
        assert!(parse_maintenance_branch_result(
            "<status code=\"ok\"><data name=\"target_project\" name=\"package\">home:alice</data></status>"
        )
        .is_none());
    }
}
