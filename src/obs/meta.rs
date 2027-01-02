use super::BuildFlag;
use super::DevelGuardBypass;
use super::DryRun;
use super::NamedRole;
use super::ObsClient;
use super::PackageMeta;
use super::ProjectMeta;
use super::Repository;
use super::RoleGrant;
use super::common::refuse_duplicate_meta_flag_elements;
use super::common::refuse_duplicate_meta_flag_elements_in_rendered;
use super::elements;
use super::has_url_scheme;
use super::maintenance::refuse_devel_project_target;
use super::parse_package_meta;
use super::parse_project_meta;
use super::parse_status_code;
use super::parse_status_ok;
use super::repository_element;
use super::tag_attr;
use super::tag_attr_names;
use super::valid_obs_filename;
use super::validate_repository_settings;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::{RoleKind, valid_obs_name, valid_role_name};
use crate::plan::plan_bypass_suffix;
use crate::spec::document::{LineKind, parse_document};
use crate::spec::{SectionKind, spec_tag};
use crate::text::has_suffix_ci;
use crate::url::build_url;
use crate::url::normalize_repo_url;
use crate::xml::XmlChild;
use crate::xml::XmlChildren;
use crate::xml::XmlDoc;
use crate::xml::skip_xml_prolog;
use crate::xml::xml_escape;
use crate::xml::xml_has_markup;

/// Set the text element `name` in `doc` to `value`, or remove it
/// when `value` is None.
fn set_text_element(
    doc: &mut XmlDoc,
    name: &str,
    value: &Option<String>,
) -> Result<(), GeectlError> {
    match value {
        Some(text) => {
            doc.replace_or_insert_element(name, &format!("<{name}>{}</{name}>", xml_escape(text)))
        }
        None => {
            doc.remove_elements(name);
            Ok(())
        }
    }
}

/// Replace the role elements in `doc` with `persons` and `groups`.
/// The caller compares first and only calls this when the roles
/// differ, so a no-change write keeps the roles where they were.
fn set_roles(
    doc: &mut XmlDoc,
    persons: &[NamedRole],
    groups: &[NamedRole],
) -> Result<(), GeectlError> {
    doc.remove_elements("person");
    doc.remove_elements("group");
    for person in persons {
        doc.append_element(&format!(
            "<person userid=\"{}\" role=\"{}\"/>",
            xml_escape(&person.name),
            xml_escape(&person.role),
        ))?;
    }
    for group in groups {
        doc.append_element(&format!(
            "<group groupid=\"{}\" role=\"{}\"/>",
            xml_escape(&group.name),
            xml_escape(&group.role),
        ))?;
    }
    Ok(())
}

/// Validate the roles of a meta write: every person name must be
/// an OBS login, against the server's format, and every group name
/// an OBS name; every role must be one of the roles the server
/// grants on projects and packages, checked with the same
/// validate_role the direct role grants use — a meta write must
/// not reach the PUT with an ungrantable role.
fn validate_roles(persons: &[NamedRole], groups: &[NamedRole]) -> Result<(), GeectlError> {
    for (label, roles) in [("person", persons), ("group", groups)] {
        for role in roles {
            let kind = if label == "person" {
                RoleKind::Person
            } else {
                RoleKind::Group
            };
            let valid = valid_role_name(kind, &role.name);
            if !valid {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {:?}", role.name),
                ));
            }
            validate_role(&role.role, &format!("{label} {:?}", role.name))?;
        }
    }
    Ok(())
}

/// Validate only the roles a meta write actually changes: a role the
/// server already holds is never re-validated, like every other
/// retained value — validating the whole merged list up front
/// refuses a write over a retained role outside the local five
/// even when the write leaves the role alone. A changed role is
/// judged by (name, role) pair within its own kind, so a person role
/// is never excused by a same-named group role.
fn validate_changed_roles(
    current_persons: &[NamedRole],
    current_groups: &[NamedRole],
    persons: &[NamedRole],
    groups: &[NamedRole],
) -> Result<(), GeectlError> {
    let held_persons: Vec<(&str, &str)> = current_persons
        .iter()
        .map(|role| (role.name.as_str(), role.role.as_str()))
        .collect();
    let held_groups: Vec<(&str, &str)> = current_groups
        .iter()
        .map(|role| (role.name.as_str(), role.role.as_str()))
        .collect();
    let changed_persons: Vec<NamedRole> = persons
        .iter()
        .filter(|role| !held_persons.contains(&(role.name.as_str(), role.role.as_str())))
        .cloned()
        .collect();
    let changed_groups: Vec<NamedRole> = groups
        .iter()
        .filter(|role| !held_groups.contains(&(role.name.as_str(), role.role.as_str())))
        .cloned()
        .collect();
    validate_roles(&changed_persons, &changed_groups)
}

/// The roles the server grants on projects and packages.
const LOCAL_ROLES: [&str; 5] = ["maintainer", "bugowner", "reviewer", "downloader", "reader"];

/// Validate a role for a direct grant on `what`: it must be one of
/// the local roles the server grants on projects and packages.
pub fn validate_role(role: &str, what: &str) -> Result<(), GeectlError> {
    if LOCAL_ROLES.contains(&role) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid OBS role {role:?} for {what}; roles are {}",
                LOCAL_ROLES.join(", ")
            ),
        ))
    }
}

/// Validate the person/group elements of a meta *file*: every
/// `<person>` must carry `userid` and `role`, every `<group>`
/// `groupid` and `role`, and every person name must be a valid OBS login,
/// against the server's format, and every group name a valid OBS name.
/// A missing attribute or an invalid name is an input error naming
/// the element. The role value is NOT judged here: a role the server
/// already holds is never re-validated, so only the write can tell a
/// retained role from a changed one — `validate_changed_roles`
/// judges the roles a set actually changes. Server responses stay
/// lenient: `parse_*_meta` reads roles through `meta_roles`, which
/// skips a role-less element instead of failing — only a file is
/// held to this shape.
pub fn validate_meta_file_grantees(text: &str) -> Result<(), GeectlError> {
    for (tag, attr) in [("person", "userid"), ("group", "groupid")] {
        // An unterminated element is a file error, not a server
        // response error: strip the response prefix the element
        // scan was written with.
        let elements = elements(text, tag).map_err(|err| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                err.context
                    .strip_prefix("unexpected OBS response: ")
                    .unwrap_or(&err.context)
                    .to_string(),
            )
        })?;
        for (element, _) in elements {
            let name = tag_attr(&element, attr).ok_or_else(|| {
                GeectlError::new(ErrorKind::InvalidInput, format!("<{tag}> without {attr}"))
            })?;
            // A missing role is a file error, not a silent skip:
            // the parse skips a role-less element, so the presence
            // check runs here. The value itself is not judged: only
            // the write can tell a retained role from a changed one.
            tag_attr(&element, "role").ok_or_else(|| {
                GeectlError::new(ErrorKind::InvalidInput, format!("<{tag}> without role"))
            })?;
            let kind = if tag == "person" {
                RoleKind::Person
            } else {
                RoleKind::Group
            };
            let valid = valid_role_name(kind, &name);
            if !valid {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {tag} name: {name:?}"),
                ));
            }
        }
    }
    Ok(())
}

/// Validate the grantees of a role change in `grant`: at least one
/// of `person` and `group` must name someone, and every person name
/// must be a valid OBS login, against the server's format, and every
/// group name a valid OBS name. Returns the grantee phrase for the
/// dry-run plan.
fn grantee_phrase(grant: &RoleGrant) -> Result<String, GeectlError> {
    for (label, name) in [
        ("person", grant.person.as_deref()),
        ("group", grant.group.as_deref()),
    ] {
        if let Some(name) = name {
            let kind = if label == "person" {
                RoleKind::Person
            } else {
                RoleKind::Group
            };
            let valid = valid_role_name(kind, name);
            if !valid {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {name:?}"),
                ));
            }
        }
    }
    match (grant.person.as_deref(), grant.group.as_deref()) {
        (Some(person), Some(group)) => Ok(format!("person {person} and group {group}")),
        (Some(person), None) => Ok(format!("person {person}")),
        (None, Some(group)) => Ok(format!("group {group}")),
        (None, None) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "a role change names no person or group: name a person or a group",
        )),
    }
}

/// Add the role in `grant` for its person and/or group to the role
/// lists. A pair already present stays where it is; a missing pair
/// is appended.
fn add_role_to_lists(
    persons: &[NamedRole],
    groups: &[NamedRole],
    grant: &RoleGrant,
) -> (Vec<NamedRole>, Vec<NamedRole>) {
    let role = grant.role.as_str();
    let mut persons = persons.to_vec();
    let mut groups = groups.to_vec();
    if let Some(name) = grant.person.as_deref()
        && !persons
            .iter()
            .any(|entry| entry.name == name && entry.role == role)
    {
        persons.push(NamedRole {
            name: name.to_string(),
            role: role.to_string(),
            email: None,
            realname: None,
        });
    }
    if let Some(name) = grant.group.as_deref()
        && !groups
            .iter()
            .any(|entry| entry.name == name && entry.role == role)
    {
        groups.push(NamedRole {
            name: name.to_string(),
            role: role.to_string(),
            email: None,
            realname: None,
        });
    }
    (persons, groups)
}

/// Remove the role in `grant` for its person and/or group from the
/// role lists. A pair that is not present is an error, never a
/// silent no-op.
fn remove_role_from_lists(
    persons: &[NamedRole],
    groups: &[NamedRole],
    grant: &RoleGrant,
    what: &str,
) -> Result<(Vec<NamedRole>, Vec<NamedRole>), GeectlError> {
    let role = grant.role.as_str();
    let mut persons = persons.to_vec();
    let mut groups = groups.to_vec();
    if let Some(name) = grant.person.as_deref() {
        if !persons
            .iter()
            .any(|entry| entry.name == name && entry.role == role)
        {
            return Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("person {name} with role {role} not found on {what}"),
            ));
        }
        persons.retain(|entry| !(entry.name == name && entry.role == role));
    }
    if let Some(name) = grant.group.as_deref() {
        if !groups
            .iter()
            .any(|entry| entry.name == name && entry.role == role)
        {
            return Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("group {name} with role {role} not found on {what}"),
            ));
        }
        groups.retain(|entry| !(entry.name == name && entry.role == role));
    }
    Ok((persons, groups))
}

/// Validate a set-bugowner grant: the role is `bugowner` and
/// exactly one of a person and a group is named. Returns the
/// grantee phrase for the plan.
fn validate_bugowner_grant(grant: &RoleGrant, what: &str) -> Result<String, GeectlError> {
    if grant.role != "bugowner" {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "setting the bugowner on {what} takes the bugowner role, not {:?}",
                grant.role
            ),
        ));
    }
    if grant.person.is_some() == grant.group.is_some() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("setting the bugowner on {what} names exactly one person or group"),
        ));
    }
    grantee_phrase(grant)
}

/// Validate a direct maintainer change before any server read:
/// the target names and the grant shape, on the same terms the
/// role calls judge them. `action` is `add`, `delete`, or
/// `set-bugowner`; a delete may name a server-held role, so only
/// a grant judges the role against the local set.
pub(crate) fn validate_maintainer_change(
    action: &str,
    project: &str,
    package: Option<&str>,
    grant: &RoleGrant,
) -> Result<(), GeectlError> {
    if !valid_obs_name(project) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS project name: {project:?}"),
        ));
    }
    if let Some(package) = package
        && !valid_obs_name(package)
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS package name: {package:?}"),
        ));
    }
    match action {
        "add" => {
            validate_role(&grant.role, "a direct grant")?;
            grantee_phrase(grant)?;
        }
        "set-bugowner" => {
            validate_bugowner_grant(grant, "the target")?;
        }
        _ => {
            grantee_phrase(grant)?;
        }
    }
    Ok(())
}

/// The role lists with every bugowner entry replaced by the one
/// in `grant`, plus the bugowner phrases that replacement
/// removes (the entries other than the one named).
fn set_bugowner_lists(
    persons: &[NamedRole],
    groups: &[NamedRole],
    grant: &RoleGrant,
) -> (Vec<NamedRole>, Vec<NamedRole>, Vec<String>) {
    let mut replaced: Vec<String> = Vec::new();
    for entry in persons.iter().filter(|entry| entry.role == "bugowner") {
        if grant.person.as_deref() != Some(entry.name.as_str()) {
            replaced.push(format!("person {}", entry.name));
        }
    }
    for entry in groups.iter().filter(|entry| entry.role == "bugowner") {
        if grant.group.as_deref() != Some(entry.name.as_str()) {
            replaced.push(format!("group {}", entry.name));
        }
    }
    // The named bugowner already held alone: the lists stand as
    // they are, entry order included, so the caller plans a skip
    // and writes nothing instead of rewriting the same roles in
    // a new order.
    let held = persons
        .iter()
        .chain(groups.iter())
        .filter(|entry| entry.role == "bugowner")
        .count();
    if replaced.is_empty() && held == 1 {
        return (persons.to_vec(), groups.to_vec(), replaced);
    }
    let persons: Vec<NamedRole> = persons
        .iter()
        .filter(|entry| entry.role != "bugowner")
        .cloned()
        .collect();
    let groups: Vec<NamedRole> = groups
        .iter()
        .filter(|entry| entry.role != "bugowner")
        .cloned()
        .collect();
    let (persons, groups) = add_role_to_lists(&persons, &groups, grant);
    (persons, groups, replaced)
}

/// Refuse a live bugowner replacement without force: removing
/// another bugowner's access is destructive, like a role
/// removal. A dry-run plan needs no force.
fn refuse_unforced_bugowner_replace(
    replaced: &[String],
    force: bool,
    dry_run: &DryRun,
    what: &str,
) -> Result<(), GeectlError> {
    if !dry_run.enabled() && !force && !replaced.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to replace bugowner {} on {what} without force: removing access is destructive; pass force to confirm",
                replaced.join(", ")
            ),
        ));
    }
    Ok(())
}

/// The dry-run plan qualifier for a bugowner replacement: the
/// plan needs no force, so it names the live refusal when the
/// replacement removes another bugowner and force is off.
fn bugowner_replace_qualifier(replaced: &[String], force: bool) -> String {
    if force || replaced.is_empty() {
        String::new()
    } else {
        format!(
            " (unverified: live refuses replacing bugowner {} without force)",
            replaced.join(", ")
        )
    }
}

/// Validate one repository of a project meta write: its name,
/// architectures, and path entries must be valid OBS names, its
/// architectures must not repeat (case-insensitively: `x86_64` and
/// `X86_64` are the same architecture), and its settings must be
/// valid. The name must not repeat across the list — that check
/// lives with the caller, which sees the whole list.
/// Deliberately lenient about shape: valid server state can have
/// no architectures or no paths (a hostsystem-only repository has
/// neither), so this check requires neither. The add path keeps
/// its own stricter check.
pub(crate) fn validate_repository_entry(repository: &Repository) -> Result<(), GeectlError> {
    if !valid_obs_name(&repository.name) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS repository name: {:?}", repository.name),
        ));
    }
    let mut seen_arches = Vec::new();
    for arch in &repository.arch {
        if !valid_obs_name(arch) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS architecture name: {arch:?}"),
            ));
        }
        let lower = arch.to_lowercase();
        if seen_arches.contains(&lower) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "duplicate architecture {arch:?} in repository {:?}",
                    repository.name
                ),
            ));
        }
        seen_arches.push(lower);
    }
    for (project, repo) in &repository.paths {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        if !valid_obs_name(repo) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS repository name: {repo:?}"),
            ));
        }
    }
    validate_repository_settings(repository)
}

/// The project kinds the OBS server accepts (`Project::TYPES`):
/// `standard`, `maintenance`, `maintenance_incident`, and
/// `maintenance_release`.
const PROJECT_KINDS: [&str; 4] = [
    "standard",
    "maintenance",
    "maintenance_incident",
    "maintenance_release",
];

/// Validate a project kind a write is about to set: the server
/// rejects anything outside its kinds, so a misspelling fails here
/// with the value named instead of a server error after a PUT.
/// Called only behind the kind comparison in the write path: a
/// kind is validated only when the write would change it, so a
/// kind the server gains later round-trips. The `--kind` flag is
/// checked up front only in dry-run; a file kind is never checked
/// at read. An explicit `standard` is normalized to absent at
/// construction (`ProjectMeta::canonicalize`).
pub(crate) fn validate_project_kind(kind: &str) -> Result<(), GeectlError> {
    if PROJECT_KINDS.contains(&kind) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid project kind {kind:?}: expected one of {}",
                PROJECT_KINDS.join(", ")
            ),
        ))
    }
}

/// Render a `<maintenance>` element for the given maintained
/// projects, in order.
fn maintenance_element(maintained: &[String]) -> String {
    let mut out = String::from("<maintenance>");
    for project in maintained {
        out.push_str(&format!("<maintains project=\"{}\"/>", xml_escape(project)));
    }
    out.push_str("</maintenance>");
    out
}

/// Validate only the repositories that changed against the fetched
/// list: a write that touches one repository must not fail on
/// pre-existing values in another — the server accepted those once,
/// and the rewrite renders them back unchanged. A name group (every
/// repository sharing a name) counts as changed when its members
/// differ from the fetched group; a changed group must carry its
/// name once, so a write that introduces a duplicate name still
/// fails. A group the fetched list already carries twice is
/// pre-existing state, not this write's, and is left alone.
fn validate_changed_repositories(
    current: &[Repository],
    new: &[Repository],
) -> Result<(), GeectlError> {
    let mut seen_names: Vec<&str> = Vec::new();
    for repository in new {
        if seen_names.contains(&repository.name.as_str()) {
            continue;
        }
        seen_names.push(repository.name.as_str());
        let new_group: Vec<&Repository> = new
            .iter()
            .filter(|entry| entry.name == repository.name)
            .collect();
        let current_group: Vec<&Repository> = current
            .iter()
            .filter(|entry| entry.name == repository.name)
            .collect();
        if new_group == current_group {
            continue;
        }
        if new_group.len() > 1 {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("duplicate repository {:?} in project meta", repository.name),
            ));
        }
        for repository in &new_group {
            validate_repository_entry(repository)?;
        }
    }
    Ok(())
}

/// Validate every maintained project in a desired maintenance list:
/// each entry is an OBS project name, like a repository path.
pub(crate) fn validate_maintenance_entries(maintained: &[String]) -> Result<(), GeectlError> {
    for project in maintained {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name in maintenance: {project:?}"),
            ));
        }
    }
    Ok(())
}

/// Validate only the maintenance entries a write adds: entries
/// the server already holds are never re-validated.
fn validate_changed_maintenance(current: &[String], new: &[String]) -> Result<(), GeectlError> {
    let added: Vec<String> = new
        .iter()
        .filter(|entry| !current.contains(entry))
        .cloned()
        .collect();
    validate_maintenance_entries(&added)
}

/// The repository settings a meta write does not model, as named in
/// the refusal: any attribute outside `name`, `rebuild`, `block`,
/// and `linkedbuild` on the repository itself; any child outside
/// `arch`, `path`, `download`, `releasetarget`, and `hostsystem` —
/// the expanded-repo `<base>` element, for one, is never part of a
/// project meta; any attribute outside
/// the modeled set on a child (`download`, `master`,
/// `releasetarget`, `hostsystem`, `path`, `arch`, `archfilter`,
/// `pubkey`); any child of `<download>` outside `archfilter`,
/// `master`, and `pubkey`; and any content inside `<master>`,
/// `<releasetarget>`, `<hostsystem>`, or `<path>`, which carry
/// attributes only. A child missing a required value is malformed,
/// not unmodeled: the parser errors on it before this check runs.
/// Text directly inside `<repository>` or `<download>`, including
/// a CDATA section, is refused the same way: the parse fails on it,
/// so it never reaches this check.
/// A duplicate `<master>`, `<archfilter>` or `<pubkey>` in one
/// `<download>` is rejected by the parse before this check runs.
fn unmodeled_repository_content(open_tag: &str, inner: &str) -> Result<Vec<String>, GeectlError> {
    let mut found = Vec::new();
    for attr in tag_attr_names(open_tag) {
        if !matches!(attr.as_str(), "name" | "rebuild" | "block" | "linkedbuild") {
            push_finding(&mut found, format!("{attr} attribute"));
        }
    }
    if open_tag.trim_end().ends_with('/') {
        // Self-closing `<repository .../>`: no children to check.
        return Ok(found);
    }
    // A comment or processing instruction inside the repository is
    // content the render drops: the typed model carries no opaque
    // entries, so a rewrite would delete it silently.
    if text_has_unquoted(inner, "<!--") {
        push_finding(&mut found, "XML comments in <repository>".to_string());
    }
    if text_has_unquoted(inner, "<?") {
        push_finding(
            &mut found,
            "processing instructions in <repository>".to_string(),
        );
    }
    let doc = XmlDoc::parse(&format!("<repository{open_tag}>{inner}</repository>"))?;
    for child in doc.child_names() {
        if !matches!(
            child,
            "arch" | "path" | "download" | "releasetarget" | "hostsystem"
        ) {
            push_finding(&mut found, format!("<{child}> elements"));
        }
    }
    for (download_tag, download_inner) in elements(inner, "download")? {
        for attr in tag_attr_names(&download_tag) {
            if !matches!(attr.as_str(), "arch" | "url" | "repotype") {
                push_finding(&mut found, format!("{attr} attribute on <download>"));
            }
        }
        if download_tag.trim_end().ends_with('/') {
            continue;
        }
        let download_doc = XmlDoc::parse(&format!(
            "<download{download_tag}>{download_inner}</download>"
        ))?;
        for child in download_doc.child_names() {
            if !matches!(child, "archfilter" | "master" | "pubkey") {
                push_finding(&mut found, format!("<{child}> elements in <download>"));
            }
        }
        for (master_tag, master_inner) in elements(&download_inner, "master")? {
            if !master_inner.trim().is_empty() {
                push_finding(&mut found, "master elements with content".to_string());
            }
            for attr in tag_attr_names(&master_tag) {
                if !matches!(attr.as_str(), "url" | "sslfingerprint") {
                    push_finding(&mut found, format!("{attr} attribute on <master>"));
                }
            }
        }
        for name in ["archfilter", "pubkey"] {
            for (tag, _) in elements(&download_inner, name)? {
                for attr in tag_attr_names(&tag) {
                    push_finding(&mut found, format!("{attr} attribute on <{name}>"));
                }
            }
        }
    }
    for (target_tag, target_inner) in elements(inner, "releasetarget")? {
        if !target_inner.trim().is_empty() {
            push_finding(
                &mut found,
                "releasetarget elements with content".to_string(),
            );
        }
        for attr in tag_attr_names(&target_tag) {
            if !matches!(attr.as_str(), "project" | "repository" | "trigger") {
                push_finding(&mut found, format!("{attr} attribute on <releasetarget>"));
            }
        }
    }
    for (host_tag, host_inner) in elements(inner, "hostsystem")? {
        if !host_inner.trim().is_empty() {
            push_finding(&mut found, "hostsystem elements with content".to_string());
        }
        for attr in tag_attr_names(&host_tag) {
            if !matches!(attr.as_str(), "project" | "repository") {
                push_finding(&mut found, format!("{attr} attribute on <hostsystem>"));
            }
        }
    }
    for (path_tag, path_inner) in elements(inner, "path")? {
        if !path_inner.trim().is_empty() {
            push_finding(&mut found, "path elements with content".to_string());
        }
        for attr in tag_attr_names(&path_tag) {
            if !matches!(attr.as_str(), "project" | "repository") {
                push_finding(&mut found, format!("{attr} attribute on <path>"));
            }
        }
    }
    for (arch_tag, _) in elements(inner, "arch")? {
        for attr in tag_attr_names(&arch_tag) {
            push_finding(&mut found, format!("{attr} attribute on <arch>"));
        }
    }
    Ok(found)
}

/// True when `text` carries `marker` (`<!--` or `<?`) as markup:
/// inside a quoted attribute value or a CDATA section the marker is
/// literal text, and a quote in element text does not hide a later
/// comment. The shared XML walk judges it.
fn text_has_unquoted(text: &str, marker: &str) -> bool {
    xml_has_markup(text, marker)
}

/// Record a refusal reason once: the same dropped piece named twice
/// reads as two problems.
fn push_finding(found: &mut Vec<String>, finding: String) {
    if !found.contains(&finding) {
        found.push(finding);
    }
}

/// Refuse a repository rewrite when the fetched document carries
/// repository settings the writer does not model: rendering the
/// repositories from the typed meta would silently delete them.
/// Runs only when the repositories would actually change — a write
/// that keeps them is an in-place edit and drops nothing.
fn refuse_unmodeled_repositories(body: &str) -> Result<(), GeectlError> {
    let body = skip_xml_prolog(body).map_err(|_| {
        GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS response: malformed project meta",
        )
    })?;
    for (open_tag, inner) in elements(body, "repository")? {
        let unmodeled = unmodeled_repository_content(&open_tag, &inner)?;
        if !unmodeled.is_empty() {
            let name = tag_attr(&open_tag, "name").unwrap_or_default();
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "repository {name:?} carries settings this writer does not model ({}); refusing to rewrite its repositories",
                    unmodeled.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// Validate build flags through the one flag validator, shared by the package
/// write path and the flag path: names must be valid OBS names, and a named
/// repository must be one of the project's.
fn validate_build_flags(
    flags: &[BuildFlag],
    project: &str,
    project_repos: Option<&[Repository]>,
) -> Result<(), GeectlError> {
    for flag in flags {
        if let Some(repository) = &flag.repository
            && !valid_obs_name(repository)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS repository name: {repository:?}"),
            ));
        }
        if let Some(arch) = &flag.arch
            && !valid_obs_name(arch)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS architecture name: {arch:?}"),
            ));
        }
    }
    let Some(repositories) = project_repos else {
        return Ok(());
    };
    for flag in flags {
        let Some(repository) = &flag.repository else {
            continue;
        };
        if repositories.iter().any(|entry| &entry.name == repository) {
            continue;
        }
        let mut available: Vec<&str> = repositories
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        available.sort();
        let available = if available.is_empty() {
            "the project has no repositories".to_string()
        } else {
            format!("available repositories: {}", available.join(", "))
        };
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("repository {repository:?} is not in project {project}: {available}"),
        ));
    }
    Ok(())
}

/// Validate a meta URL: it needs a scheme, by the shared URL check — the one
/// URL validator for meta fields — and it must not carry credentials: a
/// credentialed URL would be stored on the server verbatim and echoed back in
/// the set-meta result, so the write refuses it instead of redacting the echo.
pub(crate) fn validate_meta_url(url: &str) -> Result<(), GeectlError> {
    if !has_url_scheme(url) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "URL {:?} has no scheme",
                crate::url::sanitize_url_for_error(url)
            ),
        ));
    }
    if crate::url::url_has_credentials(url) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "URL {:?} carries credentials; a meta URL must not embed userinfo or a credential query value",
                crate::url::sanitize_url_for_error(url)
            ),
        ));
    }
    Ok(())
}

/// Validate a meta scmsync URL: it must name a repo URL (scheme, host, path),
/// not the owner/repo shape `parse_scmsync_url` demands — the server stores
/// single-segment paths too.
pub(crate) fn validate_meta_scmsync(scmsync: &str) -> Result<(), GeectlError> {
    // Refused before the normaliser: `normalize_repo_url` strips
    // userinfo for comparison, so a credentialed scmsync would
    // otherwise pass validation and be stored verbatim.
    if crate::url::url_has_credentials(scmsync) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid scmsync URL {}: carries credentials; a scmsync URL must not embed userinfo or a credential query value",
                crate::url::sanitize_url_for_error(scmsync)
            ),
        ));
    }
    let sanitized = crate::url::sanitize_url_for_error(scmsync);
    normalize_repo_url(scmsync).map_err(|err| {
        let reason = err
            .context
            .strip_prefix(&format!("invalid repo URL {sanitized}: "))
            .unwrap_or(err.context.as_str());
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid scmsync URL {sanitized}: {reason}"),
        )
    })?;
    Ok(())
}

/// Validate a devel project name: a valid OBS project name.
pub(crate) fn validate_meta_devel_project(project: &str) -> Result<(), GeectlError> {
    if valid_obs_name(project) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS project name: {project:?}"),
        ))
    }
}

/// Validate a devel package name: a valid OBS package name.
pub(crate) fn validate_meta_devel_package(package: &str) -> Result<(), GeectlError> {
    if valid_obs_name(package) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS package name: {package:?}"),
        ))
    }
}

/// The unmodeled content inside a `<build>` block: unknown child elements,
/// comments, and processing instructions — scanned over the whole inner text,
/// since the child walk never descends into a flag.
fn unmodeled_build_content(inner: &str) -> Result<Vec<String>, GeectlError> {
    let mut unmodeled = Vec::new();
    if text_has_unquoted(inner, "<!--") {
        unmodeled.push("XML comments in <build>".to_string());
    }
    if text_has_unquoted(inner, "<?") {
        unmodeled.push("processing instructions in <build>".to_string());
    }
    for child in XmlChildren::new(inner) {
        let child = match child {
            Ok(child) => child,
            Err(_) => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS response: malformed package meta",
                ));
            }
        };
        match child {
            XmlChild::Element { name, .. } if name != "disable" && name != "enable" => {
                unmodeled.push(format!("<{name}>"));
            }
            _ => {}
        }
    }
    Ok(unmodeled)
}

/// Refuse to rewrite a package's build flags while its `<build>` block carries
/// settings this writer does not model: rendering the flags would silently
/// delete them.
fn refuse_unmodeled_build_content(body: &str) -> Result<(), GeectlError> {
    let body = skip_xml_prolog(body).map_err(|_| {
        GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS response: malformed package meta",
        )
    })?;
    for (_open_tag, inner) in elements(body, "build")? {
        let unmodeled = unmodeled_build_content(&inner)?;
        if !unmodeled.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "package meta carries build settings this writer does not model ({}); refusing to rewrite its build flags",
                    unmodeled.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// The title, URL, and description read from a spec file.
struct SpecMeta {
    title: Option<String>,
    url: Option<String>,
    description: Option<String>,
}

/// Read the title, URL, and description from a spec file, like osc's
/// `read_meta_from_spec`: the first `Summary:` and `Url:` lines
/// and the first bare `%description` section, whose lines run
/// until the next directive line. An absent or empty value
/// clears the field, like osc. The tag scan stays its own reader
/// instead of the shared `parse_spec`: `Summary:` is not in
/// `parse_spec`'s output, and an empty or comment-only first
/// tag blocks nothing here where `parse_spec` reads an empty
/// first `Name:`/`Version:` as missing. What the scan shares
/// with `parse_spec` is the document model — section,
/// macro-body, and `%changelog` context — and the `spec_tag`
/// reader, so the two agree about the same spec.
fn parse_spec_meta(spec: &str) -> SpecMeta {
    let mut title = None;
    let mut url = None;
    let mut description = None;
    let mut in_description = false;
    let mut description_done = false;
    let mut collected = Vec::new();
    // One document read for both scans: section, macro-body,
    // and changelog context come from the shared model, so
    // an indented or uppercase section reads the same here
    // as in `parse_spec`, and a Summary or %description
    // spelled inside a macro body or changelog prose is not
    // the meta.
    for line in parse_document(spec).lines {
        if !line.context_exact {
            // The context from here is the fallback
            // reading: no summary, URL, or description past
            // it is read as exact meta.
            break;
        }
        if in_description {
            // The description runs until the next top-level
            // directive line — a section, conditional,
            // parser, or other %-directive, indented or not.
            // A macro-expansion prose line (`%{name} does
            // ...`) and its body lines are description text,
            // not directives.
            if line.macro_depth == 0
                && !line.continued
                && matches!(
                    line.kind,
                    LineKind::Section(_)
                        | LineKind::Conditional(_)
                        | LineKind::ParserDirective(_)
                        | LineKind::Directive(_)
                )
            {
                // The first bare description is the meta;
                // the directive line itself still reads for
                // the tag scan below.
                in_description = false;
                description_done = true;
            } else {
                collected.push(line.text);
                continue;
            }
        }
        if line.macro_depth > 0 || line.continued {
            continue;
        }
        if let LineKind::Section(section) = &line.kind {
            if section.kind == SectionKind::Changelog {
                break;
            }
            // The bare %description only: `%description -n
            // foo` is a subpackage's, not the main one.
            if !description_done
                && section.kind == SectionKind::Description
                && section.args.is_empty()
            {
                in_description = true;
            }
            continue;
        }
        // Tags live in a preamble: a Summary:/Url: line in
        // %description prose or a comment is not a tag, the
        // same section rule parse_spec reads tags by.
        if !line.in_preamble() || matches!(line.kind, LineKind::Comment(_)) {
            continue;
        }
        // An empty first tag names nothing: it must not block
        // the real tag after it.
        if title.is_none() {
            title = spec_tag(line.text, "Summary").filter(|v| !v.is_empty());
        }
        if url.is_none() {
            url = spec_tag(line.text, "Url").filter(|v| !v.is_empty());
        }
    }
    if in_description || description_done {
        description = Some(collected.join("\n").trim().to_string());
    }
    SpecMeta {
        title: title.filter(|v| !v.is_empty()),
        url: url.filter(|v| !v.is_empty()),
        description: description.filter(|v| !v.is_empty()),
    }
}

/// One field of the package-meta three-way merge: the desired
/// value only where it differs from the base; where it equals
/// the base, the fresh value stands, so a concurrent edit to
/// that field survives. Equal desired and fresh values are no
/// conflict; differing values record the field name, and the
/// fresh value stands in the (discarded) merge.
fn merge_meta_field<T: PartialEq + Clone>(
    base: &T,
    desired: &T,
    fresh: &T,
    field: &'static str,
    conflicts: &mut Vec<&'static str>,
) -> T {
    if desired == base {
        fresh.clone()
    } else if fresh == base || fresh == desired {
        desired.clone()
    } else {
        conflicts.push(field);
        fresh.clone()
    }
}

/// Three-way merge of a package meta edit against a concurrent
/// edit: base is the snapshot the edit was computed from,
/// desired the edit, fresh the re-read. `Err` names every
/// field both sides changed differently. Persons and groups
/// merge together as one field: a role edit computed against
/// the snapshot must not silently drop a concurrent role edit,
/// and splitting the pair would let half of each side stand.
/// The list fields (persons/groups, build) compare as ordered
/// lists, so a concurrent reorder or duplicate of the same
/// entries can read as a same-field conflict: a false
/// conflict, in the safe direction — nothing is PUT and the
/// caller re-runs against the fresh meta — never a dropped
/// role or flag.
fn merge_package_meta_three_way(
    base: &PackageMeta,
    desired: &PackageMeta,
    fresh: &PackageMeta,
) -> Result<PackageMeta, Vec<&'static str>> {
    let mut conflicts = Vec::new();
    let title = merge_meta_field(
        &base.title,
        &desired.title,
        &fresh.title,
        "title",
        &mut conflicts,
    );
    let description = merge_meta_field(
        &base.description,
        &desired.description,
        &fresh.description,
        "description",
        &mut conflicts,
    );
    let url = merge_meta_field(&base.url, &desired.url, &fresh.url, "url", &mut conflicts);
    let scmsync = merge_meta_field(
        &base.scmsync,
        &desired.scmsync,
        &fresh.scmsync,
        "scmsync",
        &mut conflicts,
    );
    let releasename = merge_meta_field(
        &base.releasename,
        &desired.releasename,
        &fresh.releasename,
        "releasename",
        &mut conflicts,
    );
    let devel = merge_meta_field(
        &base.devel,
        &desired.devel,
        &fresh.devel,
        "devel",
        &mut conflicts,
    );
    let (persons, groups) = merge_meta_field(
        &(&base.persons, &base.groups),
        &(&desired.persons, &desired.groups),
        &(&fresh.persons, &fresh.groups),
        "persons/groups",
        &mut conflicts,
    );
    let build = merge_meta_field(
        &base.build,
        &desired.build,
        &fresh.build,
        "build",
        &mut conflicts,
    );
    if conflicts.is_empty() {
        Ok(PackageMeta {
            name: fresh.name.clone(),
            project: fresh.project.clone(),
            title,
            description,
            url,
            scmsync,
            releasename,
            devel,
            persons: persons.clone(),
            groups: groups.clone(),
            build,
        })
    } else {
        Err(conflicts)
    }
}

/// Three-way merge of a project meta edit against a concurrent
/// edit, on the package merge's terms: `Err` names every field
/// both sides changed differently, persons and groups merge
/// together, and repositories merge as one field — a write
/// that left them alone keeps the fresh list, so a concurrent
/// repository add survives a title edit.
fn merge_project_meta_three_way(
    base: &ProjectMeta,
    desired: &ProjectMeta,
    fresh: &ProjectMeta,
) -> Result<ProjectMeta, Vec<&'static str>> {
    let mut conflicts = Vec::new();
    let kind = merge_meta_field(
        &base.kind,
        &desired.kind,
        &fresh.kind,
        "kind",
        &mut conflicts,
    );
    let title = merge_meta_field(
        &base.title,
        &desired.title,
        &fresh.title,
        "title",
        &mut conflicts,
    );
    let description = merge_meta_field(
        &base.description,
        &desired.description,
        &fresh.description,
        "description",
        &mut conflicts,
    );
    let url = merge_meta_field(&base.url, &desired.url, &fresh.url, "url", &mut conflicts);
    let scmsync = merge_meta_field(
        &base.scmsync,
        &desired.scmsync,
        &fresh.scmsync,
        "scmsync",
        &mut conflicts,
    );
    let devel = merge_meta_field(
        &base.devel,
        &desired.devel,
        &fresh.devel,
        "devel",
        &mut conflicts,
    );
    let (persons, groups) = merge_meta_field(
        &(&base.persons, &base.groups),
        &(&desired.persons, &desired.groups),
        &(&fresh.persons, &fresh.groups),
        "persons/groups",
        &mut conflicts,
    );
    let repositories = merge_meta_field(
        &base.repositories,
        &desired.repositories,
        &fresh.repositories,
        "repositories",
        &mut conflicts,
    );
    let maintenance = merge_meta_field(
        &base.maintenance,
        &desired.maintenance,
        &fresh.maintenance,
        "maintenance",
        &mut conflicts,
    );
    if conflicts.is_empty() {
        Ok(ProjectMeta {
            name: fresh.name.clone(),
            kind,
            title,
            description,
            url,
            scmsync,
            devel,
            persons: persons.clone(),
            groups: groups.clone(),
            repositories,
            maintenance,
        })
    } else {
        Err(conflicts)
    }
}

/// Three-way merge of a package meta document edit against a
/// concurrent edit, for the document-shaped writes beside
/// the typed meta write (`set_devel_project`, the link and
/// aggregate meta edits): base is the snapshot document the
/// edit was computed from, desired the edited document,
/// fresh the re-read. Child elements merge by name: a name
/// this edit changed takes the desired elements, a name it
/// left alone keeps the fresh elements, so a concurrent
/// disjoint edit survives. A name both sides changed
/// differently is a conflict naming the element. Segments
/// compare as raw XML, so a formatting-only concurrent
/// change to an element this edit also changed can read as
/// a conflict — a false conflict in the safe direction
/// (nothing PUT, re-run against the fresh meta), like the
/// typed merge's list fields. Opaque content (comments,
/// text) and root attributes ride the fresh document: the
/// document edits never change them, and a desired document
/// differing from the base only there is a conflict unless
/// the fresh document is still the base.
fn merge_package_meta_doc_three_way(
    base: &XmlDoc,
    desired: &XmlDoc,
    fresh: &XmlDoc,
) -> Result<XmlDoc, Vec<String>> {
    if base.root_name() != desired.root_name() || base.root_name() != fresh.root_name() {
        return Err(vec!["root element".to_string()]);
    }
    let mut names: Vec<&str> = Vec::new();
    for doc in [base, desired, fresh] {
        for name in doc.child_names() {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    let mut merged = fresh.clone();
    let mut conflicts: Vec<String> = Vec::new();
    let mut changed_any = false;
    for name in names {
        let base_segments = base.children_named(name);
        let desired_segments = desired.children_named(name);
        let fresh_segments = fresh.children_named(name);
        if desired_segments == base_segments {
            continue;
        }
        changed_any = true;
        if fresh_segments == base_segments || fresh_segments == desired_segments {
            // A segment of a parsed document does not always
            // re-parse as a single element of this name: the
            // scanner tolerates an unmatched nested close
            // inside a child (`<title>a</x></title>`), which
            // the single-element re-parse rejects. That edit
            // cannot be carried into the merged document, so
            // it conflicts — nothing PUT — never a panic.
            if merged.replace_elements(name, &desired_segments).is_err() {
                conflicts.push(name.to_string());
            }
        } else {
            conflicts.push(name.to_string());
        }
    }
    if !changed_any && desired != base {
        // The edit changed only opaque content or root
        // attributes, which the merge above does not carry:
        // it stands only against an unchanged fresh document.
        if fresh == base {
            return Ok(desired.clone());
        }
        conflicts.push("document".to_string());
    }
    if conflicts.is_empty() {
        Ok(merged)
    } else {
        Err(conflicts)
    }
}

impl<'a> ObsClient<'a> {
    /// The meta-write prelude, shared by the five meta-write entry
    /// points: validate the names, check the meta names the target
    /// it is for, and run the opt-in devel-project guard before the
    /// dry-run plan. One
    /// prelude, so a change to the order — the guard-before-plan
    /// rule in particular — lands once instead of five times.
    /// `meta` is the target the meta names, when the entry point
    /// carries one; `spec` is the spec file name, when the entry
    /// point names one (validated between the names and the guard);
    /// `operation` is the devel-guard operation string. The
    /// project entry points have no devel guard and no
    /// package, so they use [`ObsClient::check_project_meta_write_prelude`].
    // The parameter list is the shared prelude's shape: one
    // call carries every input the five entry points vary.
    #[allow(clippy::too_many_arguments)]
    fn check_package_meta_write_prelude(
        &self,
        project: &str,
        package: &str,
        meta: Option<&PackageMeta>,
        spec: Option<&str>,
        operation: &str,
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
        if let Some(meta) = meta
            && (meta.name != package || meta.project != project)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "package meta is for {:?}/{:?}, not {project:?}/{package:?}",
                    meta.project, meta.name
                ),
            ));
        }
        if let Some(spec) = spec
            && !valid_obs_filename(spec)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS file name: {spec:?}"),
            ));
        }
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a write the live path would refuse.
        refuse_devel_project_target(self, project, package, operation, bypass)?;
        Ok(())
    }

    /// The project half of the meta-write prelude: validate the
    /// project name and check the meta names it. The project
    /// writes carry no devel
    /// guard, so the package helper's guard step does not apply.
    fn check_project_meta_write_prelude(
        &self,
        project: &str,
        meta: &ProjectMeta,
    ) -> Result<(), GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        if meta.name != project {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("project meta is for {:?}, not {project:?}", meta.name),
            ));
        }
        Ok(())
    }

    /// Read the spec and the current package meta, and apply the
    /// spec's title/url/description onto the meta: the one
    /// read-apply the dry-run detection branch and the live branch
    /// of [`ObsClient::update_package_meta_from_spec`] share, so a
    /// new spec field lands in both or neither. Returns the fetched
    /// meta body with the updated meta.
    fn read_spec_meta(
        &self,
        project: &str,
        package: &str,
        spec: &str,
    ) -> Result<(String, PackageMeta), GeectlError> {
        let text = self.authed_cat(project, package, spec)?;
        let parsed = parse_spec_meta(&text);
        let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut meta = parse_package_meta(&body)?;
        meta.title = parsed.title;
        meta.url = parsed.url;
        meta.description = parsed.description;
        Ok((body, meta))
    }

    /// Write the project meta of `project` (`PUT
    /// /source/<project>/_meta` with the meta edited in place): kind,
    /// title, description, URL, scmsync, devel, persons, groups,
    /// repositories, and maintenance. The fetched document is edited in
    /// place, so settings outside the typed meta (lock, publish, build
    /// flags) survive untouched; nothing is PUT when nothing changed.
    /// Only the fields that differ are touched, so an unchanged write
    /// keeps the document order it fetched. A write that leaves
    /// `scmsync` set has a server side effect: the server declines the
    /// project's open requests and cleans up its packages, even when
    /// the write changed something else. Requires credentials
    /// (validated at client construction). In dry-run the write is
    /// recorded in the plan and nothing is written. Repository
    /// validation runs on what will actually be written: a dry run
    /// reads the current meta and validates only the repositories it
    /// changes, exactly as the live write does, so an unrelated
    /// repository cannot block an unrelated change in either mode. Same
    /// rule for maintenance: both modes validate only added entries.
    ///
    /// An agent writes project meta to correct a project's title or
    /// description, point it at its git source, or change who
    /// maintains it.
    pub fn set_project_meta(
        &self,
        project: &str,
        meta: &ProjectMeta,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        self.check_project_meta_write_prelude(project, meta)?;
        let url = build_url(&self.base, &["source", project, "_meta"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        self.set_project_meta_from_body(project, meta, dry_run, &body)
    }

    /// Set the project meta of `project` from the fetched snapshot:
    /// the same write as [`ObsClient::set_project_meta`], with the
    /// read and the write sharing the snapshot the caller already
    /// fetched — the body [`ObsClient::read_project_meta`] returned.
    pub fn set_project_meta_from_snapshot(
        &self,
        project: &str,
        meta: &ProjectMeta,
        dry_run: &DryRun,
        snapshot: &str,
    ) -> Result<(), GeectlError> {
        self.check_project_meta_write_prelude(project, meta)?;
        self.set_project_meta_from_body(project, meta, dry_run, snapshot)
    }

    /// Detection, the plan, and the write from one fetched snapshot
    /// body: the shared core of [`ObsClient::set_project_meta`] and
    /// [`ObsClient::set_project_meta_from_snapshot`].
    fn set_project_meta_from_body(
        &self,
        project: &str,
        meta: &ProjectMeta,
        dry_run: &DryRun,
        body: &str,
    ) -> Result<(), GeectlError> {
        // Detection: a dry run plans the write only when the edit
        // would change something — a write the live path would skip
        // as a no-op plans as a skip instead. The comparison is the
        // write's own, so a changed value is validated here exactly
        // as the live path validates it.
        if dry_run.enabled() {
            let (_, changed) = Self::edit_project_meta_doc(body, meta)?;
            if !changed {
                dry_run.note(&format!(
                    "would skip: project meta of {project} already matches"
                ));
                return Ok(());
            }
        }
        if !dry_run.allow(&format!("set project meta of {project}")) {
            return Ok(());
        }
        self.write_project_meta(project, body, meta)?;
        Ok(())
    }

    /// Edit a fetched project meta document in place and PUT it back
    /// when anything changed: the shared core of
    /// `set_project_meta` and the role operations, which read the
    /// meta once and write from the same snapshot.
    ///
    /// Guarded against concurrent edits on the same terms as
    /// the package-meta write: a re-read immediately before the
    /// PUT, a three-way merge of a differing re-read (a field
    /// this edit changed takes the desired value, a field it
    /// left alone keeps the fresh value, persons and groups
    /// together), `ProjectMetaChanged` with nothing PUT on a
    /// same-field conflict or a meta that keeps changing across
    /// three attempts. The repository operations already guard
    /// through `edit_project_meta`; this closes the same race
    /// for the typed meta writes beside them.
    fn write_project_meta(
        &self,
        project: &str,
        body: &str,
        meta: &ProjectMeta,
    ) -> Result<bool, GeectlError> {
        let (_, changed) = Self::edit_project_meta_doc(body, meta)?;
        // No change, no PUT: writing the meta that is already there
        // writes nothing. The comparison is on the parsed documents,
        // so a prolog in the fetched meta does not read as a change.
        if !changed {
            return Ok(false);
        }
        let url = build_url(&self.base, &["source", project, "_meta"], &[]);
        let mut snapshot = body.to_string();
        let mut desired = meta.clone().canonicalize();
        for _ in 0..Self::PACKAGE_META_WRITE_ATTEMPTS {
            let fresh_body = self.http.get_with(&url, &self.credentials)?;
            if fresh_body == snapshot {
                let (doc, _) = Self::edit_project_meta_doc(&snapshot, &desired)?;
                self.put_meta_doc(
                    &url,
                    &doc.render(),
                    &format!("project meta for project {project}"),
                )?;
                return Ok(true);
            }
            let base = parse_project_meta(&snapshot)?.canonicalize();
            let fresh = parse_project_meta(&fresh_body)?.canonicalize();
            let merged = merge_project_meta_three_way(&base, &desired, &fresh).map_err(
                |fields| {
                    GeectlError::new(
                        ErrorKind::ProjectMetaChanged,
                        format!(
                            "project meta of {project} changed while it was being edited (conflicting fields: {}); the change was not applied",
                            fields.join(", ")
                        ),
                    )
                },
            )?;
            if merged == fresh {
                return Ok(false);
            }
            snapshot = fresh_body;
            desired = merged;
        }
        Err(GeectlError::new(
            ErrorKind::ProjectMetaChanged,
            format!(
                "project meta of {project} kept changing while it was being edited; the change was not applied"
            ),
        ))
    }

    /// Apply the desired project meta to a fetched meta document
    /// and say whether anything changed: the pure edit step the
    /// live write and the dry-run detection share, so the plan's
    /// would-change answer is the same comparison the write uses.
    /// A changed value is validated as it is applied, like the
    /// write: an unchanged value is never re-validated.
    fn edit_project_meta_doc(
        body: &str,
        meta: &ProjectMeta,
    ) -> Result<(XmlDoc, bool), GeectlError> {
        // Canonical form, defensively: every construction point
        // already canonicalizes, but the compare below must never see
        // an unnormalized kind from any caller.
        let meta = meta.clone().canonicalize();
        let current = parse_project_meta(body)?;
        let mut doc = XmlDoc::parse(body)?;
        // The document as fetched, for the no-change check below:
        // comparing parsed documents (not rendered text) means a
        // prolog in the fetched meta, or a reorder from an edit that
        // changes nothing, does not read as a change.
        let before = doc.clone();
        if current.title != meta.title {
            set_text_element(&mut doc, "title", &meta.title)?;
        }
        if current.description != meta.description {
            set_text_element(&mut doc, "description", &meta.description)?;
        }
        if current.url != meta.url {
            // A changed URL is validated before the PUT: an unchanged URL is never re-validated.
            if let Some(url) = &meta.url {
                validate_meta_url(url)?;
            }
            set_text_element(&mut doc, "url", &meta.url)?;
        }
        if current.scmsync != meta.scmsync {
            if let Some(scmsync) = &meta.scmsync {
                validate_meta_scmsync(scmsync)?;
            }
            set_text_element(&mut doc, "scmsync", &meta.scmsync)?;
        }
        if current.devel != meta.devel {
            // A changed devel project is a name too: validated before
            // the PUT, like a changed maintenance entry.
            if let Some(devel) = &meta.devel {
                validate_meta_devel_project(devel)?;
            }
            match &meta.devel {
                Some(devel) => doc.replace_or_insert_element(
                    "devel",
                    &format!("<devel project=\"{}\"/>", xml_escape(devel)),
                )?,
                None => doc.remove_elements("devel"),
            }
        }
        // Both sides are canonical ("standard" is absent), so the
        // compare sees the stored form; the kind is validated only
        // behind this comparison, so a held kind is never re-validated.
        if current.kind != meta.kind {
            match &meta.kind {
                Some(kind) => {
                    validate_project_kind(kind)?;
                    doc.set_root_attr("kind", kind);
                }
                None => doc.remove_root_attr("kind"),
            }
        }
        if current.maintenance != meta.maintenance {
            // Added entries only: a pre-existing entry is never re-validated.
            validate_changed_maintenance(&current.maintenance, &meta.maintenance)?;
            if meta.maintenance.is_empty() {
                doc.remove_elements("maintenance");
            } else {
                doc.replace_or_insert_element(
                    "maintenance",
                    &maintenance_element(&meta.maintenance),
                )?;
            }
        }
        if current.persons != meta.persons || current.groups != meta.groups {
            validate_changed_roles(
                &current.persons,
                &current.groups,
                &meta.persons,
                &meta.groups,
            )?;
            set_roles(&mut doc, &meta.persons, &meta.groups)?;
        }
        if current.repositories != meta.repositories {
            // Validation runs here, on what will actually be
            // written, and only on the repositories that changed:
            // a write that leaves a repository alone must not fail
            // on pre-existing server values outside the modeled
            // enumerations, and a write that leaves the repositories
            // alone validates nothing at all.
            validate_changed_repositories(&current.repositories, &meta.repositories)?;
            refuse_unmodeled_repositories(body)?;
            doc.remove_elements("repository");
            for repository in &meta.repositories {
                doc.append_element(&repository_element(repository))?;
            }
        }
        // No change, no PUT: writing the meta that is already there
        // writes nothing. The comparison is on the parsed documents,
        // so a prolog in the fetched meta does not read as a change.
        // A changed write must not carry a duplicated flag
        // element into the PUT.
        let changed = doc != before;
        if changed {
            refuse_duplicate_meta_flag_elements(&doc)?;
        }
        Ok((doc, changed))
    }

    /// Write the package meta of `package` in `project` (`PUT
    /// /source/<project>/<package>/_meta` with the meta edited in
    /// place): title, description, URL, scmsync, release name, devel,
    /// persons, groups, and build flags. Same in-place terms as
    /// [`ObsClient::set_project_meta`]: settings outside the typed
    /// meta survive untouched, and nothing is PUT when nothing
    /// changed.
    ///
    /// An agent writes package meta to correct a package's title or
    /// description, point it at its git source, or change who
    /// maintains it. The devel package attribute is omitted when the
    /// devel package keeps this package's name, like
    /// `set_devel_project`.
    ///
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses a meta write into the package's devel project.
    pub fn set_package_meta(
        &self,
        project: &str,
        package: &str,
        meta: &PackageMeta,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        self.check_package_meta_write_prelude(
            project,
            package,
            Some(meta),
            None,
            "set-package-meta",
            bypass,
        )?;
        let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        self.set_package_meta_from_body(project, package, meta, dry_run, bypass, &body)
    }

    /// Set the package meta of `package` in `project` from the fetched snapshot:
    /// the same write as [`ObsClient::set_package_meta`], with the
    /// read and the write sharing the snapshot the caller already
    /// fetched — the body [`ObsClient::read_package_meta`] returned.
    pub fn set_package_meta_from_snapshot(
        &self,
        project: &str,
        package: &str,
        meta: &PackageMeta,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
        snapshot: &str,
    ) -> Result<(), GeectlError> {
        self.check_package_meta_write_prelude(
            project,
            package,
            Some(meta),
            None,
            "set-package-meta",
            bypass,
        )?;
        self.set_package_meta_from_body(project, package, meta, dry_run, bypass, snapshot)
    }

    /// Detection, the plan, and the write from one fetched snapshot
    /// body: the shared core of [`ObsClient::set_package_meta`] and
    /// [`ObsClient::set_package_meta_from_snapshot`].
    fn set_package_meta_from_body(
        &self,
        project: &str,
        package: &str,
        meta: &PackageMeta,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
        body: &str,
    ) -> Result<(), GeectlError> {
        // Detection: a dry run plans the write only when the edit
        // would change something — a write the live path would skip
        // as a no-op plans as a skip instead. The comparison is the
        // write's own, so a changed value is validated here exactly
        // as the live path validates it.
        if dry_run.enabled() {
            let (_, changed) = Self::edit_package_meta_doc(body, project, package, meta)?;
            if !changed {
                dry_run.note(&format!(
                    "would skip: package meta of {project}/{package} already matches"
                ));
                return Ok(());
            }
        }
        if !dry_run.allow(&format!(
            "set package meta of {project}/{package}{}",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(());
        }
        self.write_package_meta(project, package, body, meta)?;
        Ok(())
    }

    /// Attempts for a package-meta write: 3 in total — the first
    /// guard re-read plus up to two re-merges, like the
    /// project-meta edit. A concurrent disjoint edit is merged
    /// and re-guarded; only a meta that keeps changing across
    /// all attempts, or a same-field conflict, fails.
    const PACKAGE_META_WRITE_ATTEMPTS: usize = 3;

    /// Edit a fetched package meta document in place and PUT it back
    /// when anything changed: the shared core of
    /// `set_package_meta`, `update_package_meta_from_spec`, and the
    /// package role operations, which read the meta once and write
    /// from the same snapshot.
    ///
    /// The read-modify-write is guarded against concurrent edits,
    /// like [`ObsClient::edit_project_meta`]: the OBS API ignores
    /// `If-Match` on meta PUTs, so there is no server-side
    /// conditional write — the guard is a re-read immediately
    /// before the PUT. A re-read matching the snapshot PUTs as
    /// before. A differing re-read is three-way merged
    /// (base = the snapshot, desired = `meta`, fresh = the
    /// re-read): a field this edit changed takes the desired
    /// value, a field it left alone keeps the fresh value, so a
    /// concurrent disjoint edit survives instead of being
    /// overwritten by the stale snapshot. Persons and groups
    /// merge as one field. A field both sides changed
    /// differently is a `PackageMetaChanged` conflict and
    /// nothing is PUT; a merged edit is re-guarded against a
    /// further re-read, up to `PACKAGE_META_WRITE_ATTEMPTS`
    /// attempts, then fails the same way. The guard narrows the
    /// window to the final re-read-to-PUT transit but does not
    /// close it: a change landing in that transit is still
    /// overwritten, because the PUT itself is unconditional.
    /// An edit that changes nothing writes nothing and needs no
    /// re-read, returning `Ok(false)`; a concurrent edit that
    /// already made this edit's change likewise writes nothing.
    fn write_package_meta(
        &self,
        project: &str,
        package: &str,
        body: &str,
        meta: &PackageMeta,
    ) -> Result<bool, GeectlError> {
        let (_, changed) = Self::edit_package_meta_doc(body, project, package, meta)?;
        // No change, no PUT: writing the meta that is already there
        // writes nothing. The comparison is on the parsed documents,
        // so a prolog in the fetched meta does not read as a change.
        if !changed {
            return Ok(false);
        }
        let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        let mut snapshot = body.to_string();
        let mut desired = meta.clone();
        for _ in 0..Self::PACKAGE_META_WRITE_ATTEMPTS {
            let fresh_body = self.http.get_with(&url, &self.credentials)?;
            if fresh_body == snapshot {
                let (doc, _) = Self::edit_package_meta_doc(&snapshot, project, package, &desired)?;
                self.put_meta_doc(
                    &url,
                    &doc.render(),
                    &format!("package meta for package {project}/{package}"),
                )?;
                return Ok(true);
            }
            let base = parse_package_meta(&snapshot)?;
            let fresh = parse_package_meta(&fresh_body)?;
            let merged = merge_package_meta_three_way(&base, &desired, &fresh).map_err(
                |fields| {
                    GeectlError::new(
                        ErrorKind::PackageMetaChanged,
                        format!(
                            "package meta of {project}/{package} changed while it was being edited (conflicting fields: {}); the change was not applied",
                            fields.join(", ")
                        ),
                    )
                },
            )?;
            if merged == fresh {
                // The concurrent edit already made this edit's
                // change: the desired state stands, nothing to PUT.
                return Ok(false);
            }
            snapshot = fresh_body;
            desired = merged;
        }
        Err(GeectlError::new(
            ErrorKind::PackageMetaChanged,
            format!(
                "package meta of {project}/{package} kept changing while it was being edited; the change was not applied"
            ),
        ))
    }

    /// PUT a document-shaped package meta edit under the
    /// same concurrent-edit guard as
    /// [`ObsClient::write_package_meta`], for the writes
    /// whose edit is a document rather than a typed meta:
    /// `set_devel_project` (whose redundant `package`
    /// attribute the typed write would canonicalize away)
    /// and the link/aggregate target meta edits. `snapshot`
    /// is the meta body the edit was computed from, or
    /// `None` when the target did not exist in the project
    /// yet (absent, or only inherited through a project
    /// link) and `desired` creates it. `what` names the
    /// write in the unexpected-response error, on
    /// `put_meta_doc`'s terms. Returns whether anything was
    /// PUT.
    ///
    /// An existing target is re-read immediately before the
    /// PUT: a matching re-read PUTs as before, a differing
    /// one is three-way merged by element name
    /// ([`merge_package_meta_doc_three_way`]) and re-guarded
    /// up to `PACKAGE_META_WRITE_ATTEMPTS` attempts, a
    /// same-element conflict fails as `PackageMetaChanged`
    /// with nothing PUT, and a target deleted meanwhile
    /// fails the same way instead of being resurrected. A
    /// creating write re-reads too: still absent (or still
    /// only inherited) PUTs, a target created meanwhile
    /// with exactly the desired meta writes nothing, and
    /// one created with anything else — including a meta
    /// naming no project, which is not the inherited shape
    /// — fails as `PackageMetaChanged` instead of being
    /// overwritten.
    /// Like the typed guard, this narrows the window to the
    /// final re-read-to-PUT transit; the PUT itself is
    /// unconditional because OBS ignores `If-Match`.
    pub(crate) fn guarded_package_meta_doc_write(
        &self,
        project: &str,
        package: &str,
        snapshot: Option<&str>,
        desired: &XmlDoc,
        what: &str,
    ) -> Result<bool, GeectlError> {
        refuse_duplicate_meta_flag_elements(desired)?;
        let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        let Some(snapshot) = snapshot else {
            match self.http.get_with(&url, &self.credentials) {
                Err(err) if err.status() == Some(404) => {}
                Err(err) => return Err(err),
                Ok(fresh_body) => {
                    let fresh = XmlDoc::parse(&fresh_body)?;
                    // A meta naming no project (or not a package
                    // meta at all) is not the inherited shape —
                    // an inherited meta names its own project —
                    // so a standing unverified target fails
                    // closed instead of being PUT over.
                    if fresh.root_name() != "package" || fresh.root_attr("project").is_none() {
                        return Err(GeectlError::new(
                            ErrorKind::PackageMetaChanged,
                            format!(
                                "package meta of {project}/{package} was created while it was being edited; the change was not applied"
                            ),
                        ));
                    }
                    if fresh.root_attr("project").as_deref() == Some(project) {
                        if fresh == *desired {
                            return Ok(false);
                        }
                        return Err(GeectlError::new(
                            ErrorKind::PackageMetaChanged,
                            format!(
                                "package meta of {project}/{package} was created while it was being edited; the change was not applied"
                            ),
                        ));
                    }
                }
            }
            self.put_meta_doc(&url, &desired.render(), what)?;
            return Ok(true);
        };
        let mut snapshot = snapshot.to_string();
        let mut desired = desired.clone();
        for _ in 0..Self::PACKAGE_META_WRITE_ATTEMPTS {
            let fresh_body = match self.http.get_with(&url, &self.credentials) {
                Ok(body) => body,
                Err(err) if err.status() == Some(404) => {
                    return Err(GeectlError::new(
                        ErrorKind::PackageMetaChanged,
                        format!(
                            "package meta of {project}/{package} was deleted while it was being edited; the change was not applied"
                        ),
                    ));
                }
                Err(err) => return Err(err),
            };
            if fresh_body == snapshot {
                self.put_meta_doc(&url, &desired.render(), what)?;
                return Ok(true);
            }
            let base = XmlDoc::parse(&snapshot)?;
            let fresh = XmlDoc::parse(&fresh_body)?;
            let merged = merge_package_meta_doc_three_way(&base, &desired, &fresh).map_err(
                |fields| {
                    GeectlError::new(
                        ErrorKind::PackageMetaChanged,
                        format!(
                            "package meta of {project}/{package} changed while it was being edited (conflicting fields: {}); the change was not applied",
                            fields.join(", ")
                        ),
                    )
                },
            )?;
            if merged == fresh {
                // The concurrent edit already made this edit's
                // change: the desired state stands, nothing
                // to PUT.
                return Ok(false);
            }
            snapshot = fresh_body;
            desired = merged;
        }
        Err(GeectlError::new(
            ErrorKind::PackageMetaChanged,
            format!(
                "package meta of {project}/{package} kept changing while it was being edited; the change was not applied"
            ),
        ))
    }

    /// Apply the desired package meta to a fetched meta document
    /// and say whether anything changed: the pure edit step the
    /// live write and the dry-run detection share, so the plan's
    /// would-change answer is the same comparison the write uses.
    /// A changed value is validated as it is applied, like the
    /// write: an unchanged value is never re-validated.
    fn edit_package_meta_doc(
        body: &str,
        project: &str,
        package: &str,
        meta: &PackageMeta,
    ) -> Result<(XmlDoc, bool), GeectlError> {
        let current = parse_package_meta(body)?;
        let mut doc = XmlDoc::parse(body)?;
        // The document as fetched, for the no-change check below:
        // comparing parsed documents (not rendered text) means a
        // prolog in the fetched meta, or a reorder from an edit that
        // changes nothing, does not read as a change.
        let before = doc.clone();
        if current.title != meta.title {
            set_text_element(&mut doc, "title", &meta.title)?;
        }
        if current.description != meta.description {
            set_text_element(&mut doc, "description", &meta.description)?;
        }
        if current.url != meta.url {
            if let Some(url) = &meta.url {
                validate_meta_url(url)?;
            }
            set_text_element(&mut doc, "url", &meta.url)?;
        }
        if current.scmsync != meta.scmsync {
            if let Some(scmsync) = &meta.scmsync {
                validate_meta_scmsync(scmsync)?;
            }
            set_text_element(&mut doc, "scmsync", &meta.scmsync)?;
        }
        if current.releasename != meta.releasename {
            set_text_element(&mut doc, "releasename", &meta.releasename)?;
        }
        if current.devel != meta.devel {
            if let Some((devel_project, devel_package)) = &meta.devel {
                validate_meta_devel_project(devel_project)?;
                validate_meta_devel_package(devel_package)?;
            }
            match &meta.devel {
                Some((devel_project, devel_package)) => {
                    let element = if devel_package == package {
                        format!("<devel project=\"{}\"/>", xml_escape(devel_project))
                    } else {
                        format!(
                            "<devel project=\"{}\" package=\"{}\"/>",
                            xml_escape(devel_project),
                            xml_escape(devel_package),
                        )
                    };
                    doc.replace_or_insert_element("devel", &element)?;
                }
                None => doc.remove_elements("devel"),
            }
        }
        if current.persons != meta.persons || current.groups != meta.groups {
            validate_changed_roles(
                &current.persons,
                &current.groups,
                &meta.persons,
                &meta.groups,
            )?;
            set_roles(&mut doc, &meta.persons, &meta.groups)?;
        }
        if current.build != meta.build {
            // Validation runs here, on the flags the write actually changes,
            // and the unmodeled-content gate runs here too: a write that leaves
            // the flags alone validates nothing.
            let changed: Vec<BuildFlag> = meta
                .build
                .iter()
                .filter(|flag| !current.build.contains(flag))
                .cloned()
                .collect();
            validate_build_flags(&changed, project, None)?;
            refuse_unmodeled_build_content(body)?;
            if meta.build.is_empty() {
                doc.remove_elements("build");
            } else {
                let mut element = String::from("<build>");
                for flag in &meta.build {
                    element.push_str(&format!(
                        "<{}",
                        if flag.enabled { "enable" } else { "disable" }
                    ));
                    if let Some(repository) = &flag.repository {
                        element.push_str(&format!(" repository=\"{}\"", xml_escape(repository)));
                    }
                    if let Some(arch) = &flag.arch {
                        element.push_str(&format!(" arch=\"{}\"", xml_escape(arch)));
                    }
                    element.push_str("/>");
                }
                element.push_str("</build>");
                doc.replace_or_insert_element("build", &element)?;
            }
        }
        // No change, no PUT: writing the meta that is already there
        // writes nothing. The comparison is on the parsed documents,
        // so a prolog in the fetched meta does not read as a change.
        // A changed write must not carry a duplicated flag
        // element into the PUT.
        let changed = doc != before;
        if changed {
            refuse_duplicate_meta_flag_elements(&doc)?;
        }
        Ok((doc, changed))
    }

    /// Disable the repository named `name` for the builds of package
    /// `package` in project `project`: the package meta gains a
    /// repository-scoped `<disable>` build flag for it, so the package
    /// stops building in that repository while the repository stays in
    /// the project and every other package is unaffected — a gate
    /// disables one base in the package meta instead of removing it
    /// from the project, which would drop it for every package. The
    /// repository must be one of the project's repositories: a name the
    /// project does not carry is refused, naming the repositories it
    /// does carry, so a typo cannot silently disable nothing. Disabling
    /// a repository that is already disabled writes nothing and reports
    /// no change. Requires credentials. In dry-run the disable is
    /// recorded in the plan and nothing is written. `bypass` bypasses
    /// the opt-in devel-project write guard.
    pub fn disable_package_repository(
        &self,
        project: &str,
        package: &str,
        name: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<bool, GeectlError> {
        self.set_package_repository_flag(project, package, name, false, dry_run, bypass)
    }

    /// Re-enable the repository named `name` for the builds of
    /// package `package` in project `project`: the repository-scoped
    /// `<disable>` build flag for it is removed from the package
    /// meta (`PUT /source/<project>/<package>/_meta` with the meta
    /// edited in place), so the package builds in that repository
    /// again. The inverse of
    /// [`ObsClient::disable_package_repository`]: the same
    /// repository-name validation, the same no-change report when
    /// the repository is not disabled, the same guard, dry-run, and
    /// credential terms.
    pub fn enable_package_repository(
        &self,
        project: &str,
        package: &str,
        name: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<bool, GeectlError> {
        self.set_package_repository_flag(project, package, name, true, dry_run, bypass)
    }

    /// The shared core of [`ObsClient::disable_package_repository`]
    /// and [`ObsClient::enable_package_repository`]: validate the
    /// names, run the devel-project guard, record the dry-run plan,
    /// require credentials, refuse a repository the project does not
    /// carry, then read the package meta once and write it back from
    /// the same snapshot. Returns true when the build flags
    /// changed; a repository already in the desired state writes
    /// nothing and reports no change.
    fn set_package_repository_flag(
        &self,
        project: &str,
        package: &str,
        name: &str,
        enable: bool,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<bool, GeectlError> {
        for (label, value) in [
            ("project", project),
            ("package", package),
            ("repository", name),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let operation = if enable {
            "repo-enable"
        } else {
            "repo-disable"
        };
        refuse_devel_project_target(self, project, package, operation, bypass)?;
        let verb = if enable { "enable" } else { "disable" };
        // The read is authenticated with the client's validated
        // credentials, like the live path's read: the plan prints only
        // what it verified. Detection: a dry run reads the project and
        // package meta and plans the flag only when it would change — a
        // flag already in the desired state plans as a skip instead, so
        // the plan says what the dry run in fact does.
        if dry_run.enabled() {
            let (_, project_meta) = self.read_project_meta(project)?;
            validate_build_flags(
                &[BuildFlag {
                    enabled: enable,
                    repository: Some(name.to_string()),
                    arch: None,
                }],
                project,
                Some(&project_meta.repositories),
            )?;
            let (_, meta) = self.read_package_meta(project, package)?;
            let (_, changed) = if enable {
                enable_build_flag_for(&meta.build, name)
            } else {
                disable_build_flag_for(&meta.build, name)
            };
            if !changed {
                let state = if enable { "enabled" } else { "disabled" };
                dry_run.note(&format!(
                    "would skip: repository {name} already {state} for package {project}/{package}{}",
                    plan_bypass_suffix(bypass)
                ));
                return Ok(false);
            }
        }
        if !dry_run.allow(&format!(
            "{verb} repository {name} for package {project}/{package}{}",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(false);
        }
        let (_, project_meta) = self.read_project_meta(project)?;
        // The flag the operation adds is validated through the shared helper —
        // shape and membership — before the package meta is read.
        validate_build_flags(
            &[BuildFlag {
                enabled: enable,
                repository: Some(name.to_string()),
                arch: None,
            }],
            project,
            Some(&project_meta.repositories),
        )?;
        let (body, mut meta) = self.read_package_meta(project, package)?;
        let (build, changed) = if enable {
            enable_build_flag_for(&meta.build, name)
        } else {
            disable_build_flag_for(&meta.build, name)
        };
        if !changed {
            return Ok(false);
        }
        meta.build = build;
        self.write_package_meta(project, package, &body, &meta)?;
        Ok(true)
    }

    /// Update the package meta of `package` in `project` from its spec
    /// file (`updatepacmetafromspec`): the spec's `Summary` becomes the
    /// title, its `Url` the URL, and its `%description` section the
    /// description — like osc. The spec file is found by listing the
    /// package files when exactly one `*.spec` exists; otherwise the
    /// caller names it with `spec`. The listing and the spec read go
    /// through the authenticated source endpoints, so restricted
    /// projects and the `_project` pseudo-package work: the public
    /// source routes cannot address them. The other meta fields
    /// (release name, devel, persons, groups, scmsync, build flags) are
    /// kept as they are, and nothing is PUT when nothing changed.
    /// Requires credentials (validated at client construction). In
    /// dry-run the update is recorded in the plan and nothing is
    /// written.
    ///
    /// An agent updates package meta from the spec after editing the
    /// spec, so the meta shown on the server matches the package
    /// without hand-editing XML.
    ///
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses a meta update into the package's devel project.
    pub fn update_package_meta_from_spec(
        &self,
        project: &str,
        package: &str,
        spec: Option<&str>,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        self.check_package_meta_write_prelude(
            project,
            package,
            None,
            spec,
            "update-package-meta-from-spec",
            bypass,
        )?;
        // The spec name the plan names is the one the update reads —
        // a named spec or the auto-discovered one — so the plan says
        // which file the fields come from either way.
        let spec = match spec {
            Some(spec) => spec.to_string(),
            None => self.discover_spec_file(project, package)?,
        };
        let spec_part = format!(" ({spec})");
        // Detection: a dry run discovers and reads the spec and the
        // current meta, and plans the update only when the spec
        // fields would change something — a meta that already
        // matches the spec plans as a skip instead, so the plan
        // says what the dry run in fact does. The comparison is
        // the write's own.
        if dry_run.enabled() {
            let (body, meta) = self.read_spec_meta(project, package, &spec)?;
            let (_, changed) = Self::edit_package_meta_doc(&body, project, package, &meta)?;
            if !changed {
                dry_run.note(&format!(
                    "would skip: package meta of {project}/{package} already matches the spec"
                ));
                return Ok(());
            }
        }
        if !dry_run.allow(&format!(
            "update package meta of {project}/{package} from spec{spec_part}{}",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(());
        }
        let (body, meta) = self.read_spec_meta(project, package, &spec)?;
        self.write_package_meta(project, package, &body, &meta)?;
        Ok(())
    }

    /// Read the project meta through the authenticated source route
    /// (`GET /source/<project>/_meta`), returning the fetched body
    /// with the parsed meta: the role operations and the meta writes
    /// write from the same snapshot they read, so a change between
    /// the read and the write cannot be overwritten.
    pub fn read_project_meta(&self, project: &str) -> Result<(String, ProjectMeta), GeectlError> {
        let url = build_url(&self.base, &["source", project, "_meta"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let meta = parse_project_meta(&body)?;
        Ok((body, meta))
    }

    /// Read the package meta through the authenticated source route
    /// (`GET /source/<project>/<package>/_meta`), returning the
    /// fetched body with the parsed meta: the role operations and the
    /// meta writes write from the same snapshot they read, and the
    /// write's guard re-read merges or conflicts against that
    /// snapshot, so a change between the read and the write is not
    /// silently overwritten.
    pub fn read_package_meta(
        &self,
        project: &str,
        package: &str,
    ) -> Result<(String, PackageMeta), GeectlError> {
        let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let meta = parse_package_meta(&body)?;
        Ok((body, meta))
    }

    /// Grant the role in `grant` to its person and/or group on project
    /// `project` (direct grant: read the project meta, add the role,
    /// write it back). The role in `grant` must be one of the local
    /// roles the server grants on projects and packages: maintainer,
    /// bugowner, reviewer, downloader, reader. A pair already present
    /// is left alone, so granting a role that is already held writes
    /// nothing. `removed` names the (login, roles) pairs the caller
    /// already removed — or planned to remove, in dry-run — before this
    /// grant: the skip decision reads the post-removal state, so a
    /// grant restoring a removed role plans a write instead of a skip
    /// against the stale read. Requires credentials (validated at
    /// client construction). In dry-run the grant is recorded in the
    /// plan and nothing is written.
    ///
    /// Returns whether the meta changed, or would change in
    /// dry-run; granting a role already held returns `false`.
    ///
    /// An agent grants a role directly when the grant needs no
    /// review: the request-based `file_add_role` asks for a role
    /// instead.
    pub fn role_add_project(
        &self,
        project: &str,
        grant: &RoleGrant,
        removed: &[(String, Vec<String>)],
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        let role = grant.role.as_str();
        validate_role(role, &format!("project {project:?}"))?;
        let grantees = grantee_phrase(grant)?;
        // The read is authenticated with the client's validated
        // credentials, like the live path's read: the plan prints only
        // what it verified. Detection: the grant is computed from the
        // meta just read, so a grant already held plans as a skip
        // instead of a write — the plan says what the dry run in fact
        // does. The read and the write share one snapshot, so a change
        // between them cannot be overwritten.
        let (body, mut meta) = self.read_project_meta(project)?;
        // The caller may have removed roles the read still shows —
        // but only in a dry-run plan: the removals are planned, not
        // written, so the read is stale and the skip decision must
        // read the post-removal state. Live, the removals were
        // already written before this grant and each grant re-reads,
        // so the read already reflects them — filtering live would
        // strip a role an earlier grant in the same call just
        // re-added, and the write would silently drop it.
        let base_persons: Vec<NamedRole> = if dry_run.enabled() {
            meta.persons
                .iter()
                .filter(|entry| {
                    !removed
                        .iter()
                        .any(|(login, roles)| entry.name == *login && roles.contains(&entry.role))
                })
                .cloned()
                .collect()
        } else {
            meta.persons.clone()
        };
        let (persons, groups) = add_role_to_lists(&base_persons, &meta.groups, grant);
        if dry_run.enabled() && persons == base_persons && groups == meta.groups {
            dry_run.note(&format!(
                "would skip: {role} role for {grantees} already present on project {project}"
            ));
            return Ok(false);
        }
        if !dry_run.allow(&format!(
            "add {role} role for {grantees} on project {project}"
        )) {
            return Ok(true);
        }
        meta.persons = persons;
        meta.groups = groups;
        self.write_project_meta(project, &body, &meta)
    }

    /// Grant the role in `grant` to its person and/or group on package `package`
    /// in project `project` (direct grant: read the package meta,
    /// add the role, write it back). Same terms as
    /// [`ObsClient::role_add_project`].
    ///
    /// Returns whether the meta changed, or would change in
    /// dry-run; granting a role already held returns `false`.
    ///
    /// An agent grants a package role directly when the grant needs
    /// no review: the request-based `file_add_role` asks for a role
    /// instead.
    pub fn role_add_package(
        &self,
        project: &str,
        package: &str,
        grant: &RoleGrant,
        removed: &[(String, Vec<String>)],
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let role = grant.role.as_str();
        validate_role(role, &format!("package {project:?}/{package:?}"))?;
        let grantees = grantee_phrase(grant)?;
        // The read is authenticated with the client's validated
        // credentials, like the live path's read: the plan prints only
        // what it verified. Detection: the grant is computed from the
        // meta just read, so a grant already held plans as a skip
        // instead of a write — the plan says what the dry run in fact
        // does. The read and the write share one snapshot, so a change
        // between them cannot be overwritten.
        let (body, mut meta) = self.read_package_meta(project, package)?;
        // The caller may have removed roles the read still shows —
        // but only in a dry-run plan: the removals are planned, not
        // written, so the read is stale and the skip decision must
        // read the post-removal state. Live, the removals were
        // already written before this grant and each grant re-reads,
        // so the read already reflects them — filtering live would
        // strip a role an earlier grant in the same call just
        // re-added, and the write would silently drop it.
        let base_persons: Vec<NamedRole> = if dry_run.enabled() {
            meta.persons
                .iter()
                .filter(|entry| {
                    !removed
                        .iter()
                        .any(|(login, roles)| entry.name == *login && roles.contains(&entry.role))
                })
                .cloned()
                .collect()
        } else {
            meta.persons.clone()
        };
        let (persons, groups) = add_role_to_lists(&base_persons, &meta.groups, grant);
        if dry_run.enabled() && persons == base_persons && groups == meta.groups {
            dry_run.note(&format!(
                "would skip: {role} role for {grantees} already present on package {project}/{package}"
            ));
            return Ok(false);
        }
        if !dry_run.allow(&format!(
            "add {role} role for {grantees} on package {project}/{package}"
        )) {
            return Ok(true);
        }
        meta.persons = persons;
        meta.groups = groups;
        self.write_package_meta(project, package, &body, &meta)
    }

    /// Remove the role in `grant` from its person and/or group on
    /// project `project` (direct removal: read the project meta, remove
    /// the role, write it back). Force-confirmed: without `force` the
    /// call refuses — removing access is destructive. A dry-run plan
    /// needs no force. A pair that is not present is an error, never a
    /// silent no-op. Removing the last maintainer is refused even with
    /// force: grant a maintainer role to someone else first, or ask an
    /// administrator to restore one — a project with no maintainer
    /// leaves a non-admin user unable to write it. The zero-maintainer
    /// state itself is reachable only by writing the project meta
    /// directly with [`ObsClient::set_project_meta`], which this guard
    /// does not block. Requires credentials (validated at client
    /// construction). In dry-run the removal is recorded in the plan
    /// and nothing is written.
    ///
    /// Returns whether the meta changed, or would change in
    /// dry-run.
    ///
    /// An agent removes a role directly when the removal needs no
    /// review.
    pub fn role_remove_project(
        &self,
        project: &str,
        grant: &RoleGrant,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        let role = grant.role.as_str();
        // No up-front role validation here: the removal matches
        // what the meta holds and never writes a new role, so a
        // server-held role outside the local set (an `admin` left
        // by an older server, for example) is still removable.
        // The set path keeps its validation: granting an
        // out-of-range role would write a role the server cannot
        // hold. A role nobody holds fails below as not present.
        let grantees = grantee_phrase(grant)?;
        // Live only: refuse without force before any credential
        // check or server read — a no-force live call must report
        // the confirmation refusal, not a credential error, and
        // must not pay for reads it will not use. Dry-run still
        // plans first (see below).
        if !dry_run.enabled() && !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to remove {role} role for {grantees} from project {project} without force: removing access is destructive; pass force to confirm"
                ),
            ));
        }
        // The read is authenticated with the client's validated
        // credentials, like the live path's read: the plan prints only
        // what it verified. Detection: the removal is computed from the
        // meta just read — a pair that is not present fails here, like
        // the live path, and removing the last maintainer is refused
        // here too, so the plan refuses a removal the live path would
        // refuse. The read and the write share one snapshot.
        let (body, mut meta) = self.read_project_meta(project)?;
        let (persons, groups) = remove_role_from_lists(
            &meta.persons,
            &meta.groups,
            grant,
            &format!("project {project}"),
        )?;
        if meta
            .persons
            .iter()
            .chain(meta.groups.iter())
            .any(|entry| entry.role == "maintainer")
            && !persons
                .iter()
                .chain(groups.iter())
                .any(|entry| entry.role == "maintainer")
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to remove the last maintainer of project {project}: the project would have no maintainer left; grant a maintainer role to someone else first"
                ),
            ));
        }
        // The dry-run plan needs no force: the plan is recorded and the call succeeds — the
        // live-only force guard above already refused a live call without force. The
        // qualifier names that refusal, so it reads only when force is off: with force the
        // live call would not refuse.
        let force_qualifier = if force {
            ""
        } else {
            " (unverified: live refuses this removal without force)"
        };
        if !dry_run.allow(&format!(
            "remove {role} role for {grantees} from project {project}{force_qualifier}"
        )) {
            return Ok(true);
        }
        meta.persons = persons;
        meta.groups = groups;
        self.write_project_meta(project, &body, &meta)
    }

    /// Remove the role in `grant` from its person and/or group on package
    /// `package` in project `project` (direct removal: read the
    /// package meta, remove the role, write it back). Same terms as
    /// [`ObsClient::role_remove_project`], except removing the last
    /// package maintainer is allowed: the project maintainers still
    /// cover the package.
    ///
    /// Returns whether the meta changed, or would change in
    /// dry-run.
    ///
    /// An agent removes a package role directly when the removal
    /// needs no review.
    pub fn role_remove_package(
        &self,
        project: &str,
        package: &str,
        grant: &RoleGrant,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let role = grant.role.as_str();
        // No up-front role validation here, for the same reason as
        // the project path above: the removal matches what the
        // meta holds and never writes a new role.
        let grantees = grantee_phrase(grant)?;
        // Live only: refuse without force before any credential
        // check or server read — a no-force live call must report
        // the confirmation refusal, not a credential error, and
        // must not pay for reads it will not use. Dry-run still
        // plans first (see below).
        if !dry_run.enabled() && !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to remove {role} role for {grantees} from package {project}/{package} without force: removing access is destructive; pass force to confirm"
                ),
            ));
        }
        // The read is authenticated with the client's validated
        // credentials, like the live path's read: the plan prints only
        // what it verified. Detection: the removal is computed from the
        // meta just read — a pair that is not present fails here, like
        // the live path, so the plan refuses a removal the live path
        // would refuse. The read and the write share one snapshot.
        let (body, mut meta) = self.read_package_meta(project, package)?;
        let (persons, groups) = remove_role_from_lists(
            &meta.persons,
            &meta.groups,
            grant,
            &format!("package {project}/{package}"),
        )?;
        // The dry-run plan needs no force: the plan is recorded and the call succeeds — the
        // live-only force guard above already refused a live call without force. The
        // qualifier names that refusal, so it reads only when force is off: with force the
        // live call would not refuse.
        let force_qualifier = if force {
            ""
        } else {
            " (unverified: live refuses this removal without force)"
        };
        if !dry_run.allow(&format!(
            "remove {role} role for {grantees} from package {project}/{package}{force_qualifier}"
        )) {
            return Ok(true);
        }
        meta.persons = persons;
        meta.groups = groups;
        self.write_package_meta(project, package, &body, &meta)
    }

    /// Set the bugowner of project `project` to the person or group in
    /// `grant` (direct write: read the project meta, replace every
    /// bugowner entry with the one named, write it back). The grant's
    /// role must be `bugowner` and it names exactly one of a person and
    /// a group. Replacing bugowners other than the one named is
    /// force-confirmed: without `force` the live call refuses, while a
    /// dry-run plan names that refusal. Setting the bugowner already
    /// held, or setting one where none is held, needs no force and
    /// writes nothing when nothing changes. Returns whether the meta
    /// changed, or would change in dry-run; setting the bugowner
    /// already held returns `false`. Requires credentials (validated at
    /// client construction).
    pub fn set_bugowner_project(
        &self,
        project: &str,
        grant: &RoleGrant,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        let grantees = validate_bugowner_grant(grant, &format!("project {project:?}"))?;
        let (body, mut meta) = self.read_project_meta(project)?;
        let (persons, groups, replaced) = set_bugowner_lists(&meta.persons, &meta.groups, grant);
        if persons == meta.persons && groups == meta.groups {
            if dry_run.enabled() {
                dry_run.note(&format!(
                    "would skip: bugowner for {grantees} already set on project {project}"
                ));
            }
            return Ok(false);
        }
        refuse_unforced_bugowner_replace(&replaced, force, dry_run, &format!("project {project}"))?;
        if !dry_run.allow(&format!(
            "set bugowner for {grantees} on project {project}{}",
            bugowner_replace_qualifier(&replaced, force)
        )) {
            return Ok(true);
        }
        meta.persons = persons;
        meta.groups = groups;
        self.write_project_meta(project, &body, &meta)
    }

    /// Set the bugowner of package `package` in project
    /// `project` to the person or group in `grant`. Same terms
    /// as [`ObsClient::set_bugowner_project`].
    pub fn set_bugowner_package(
        &self,
        project: &str,
        package: &str,
        grant: &RoleGrant,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let grantees = validate_bugowner_grant(grant, &format!("package {project:?}/{package:?}"))?;
        let (body, mut meta) = self.read_package_meta(project, package)?;
        let (persons, groups, replaced) = set_bugowner_lists(&meta.persons, &meta.groups, grant);
        if persons == meta.persons && groups == meta.groups {
            if dry_run.enabled() {
                dry_run.note(&format!(
                    "would skip: bugowner for {grantees} already set on package {project}/{package}"
                ));
            }
            return Ok(false);
        }
        refuse_unforced_bugowner_replace(
            &replaced,
            force,
            dry_run,
            &format!("package {project}/{package}"),
        )?;
        if !dry_run.allow(&format!(
            "set bugowner for {grantees} on package {project}/{package}{}",
            bugowner_replace_qualifier(&replaced, force)
        )) {
            return Ok(true);
        }
        meta.persons = persons;
        meta.groups = groups;
        self.write_package_meta(project, package, &body, &meta)
    }

    /// The single `*.spec` file of a package: the spec file is found
    /// by listing the package files when exactly one exists.
    fn discover_spec_file(&self, project: &str, package: &str) -> Result<String, GeectlError> {
        let specs: Vec<String> = self
            .authed_directory_listing(project, package, &[])?
            .entries
            .into_iter()
            .map(|file| file.name)
            .filter(|name| has_suffix_ci(name, ".spec"))
            .collect();
        match specs.len() {
            1 => Ok(specs.into_iter().next().unwrap()),
            0 => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("no spec file in {project}/{package}; name one"),
            )),
            _ => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "multiple spec files in {project}/{package}: {}; name one",
                    specs.join(", ")
                ),
            )),
        }
    }

    /// PUT a rendered meta document back to the server, and fail
    /// closed when the server does not answer `<status code="ok"/>`.
    /// A duplicated flag element refuses before the PUT. The
    /// outcome rides as data: a non-ok status document is the
    /// server refusing (definitively not applied), a body that
    /// is not a status document and an ambiguous transport
    /// failure may have landed.
    fn put_meta_doc(&self, url: &str, rendered: &str, what: &str) -> Result<(), GeectlError> {
        refuse_duplicate_meta_flag_elements_in_rendered(rendered)?;
        let body = self
            .http
            .put(url, rendered, &self.credentials)
            .map_err(|err| {
                if err.is_ambiguous_mutation_failure() {
                    err.with_may_have_applied()
                } else {
                    err
                }
            })?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            let preview = crate::debug::format_body_preview(&body);
            let received = if preview.is_empty() {
                "<empty response>"
            } else {
                preview.as_str()
            };
            let err = GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS {what} response; received: {received}"),
            );
            Err(if parse_status_code(&body).is_some() {
                err.with_definitively_not_applied()
            } else {
                err.with_may_have_applied()
            })
        }
    }
}

/// The build-flag list after disabling repository `name` for one
/// package, and whether it changed: the repository-scoped `<disable>`
/// for it is added, and any `<enable>` for it is removed first.
///
/// The backend scores a matching flag by specificity
/// (`BSUtil::enabled`: a disable scores 1, +2 when it names an
/// architecture, +4 when it names a repository; an enable scores 0,
/// +2, +4 the same way; the higher score wins, a tie goes to the
/// disable), so an arch-scoped enable for the repository would
/// otherwise keep it enabled on that architecture despite the
/// repository-wide disable: every enable for the repository goes,
/// whatever its architecture. Arch-scoped disables for it stay:
/// they point the same way. A repository-wide disable already
/// covers the repository, so no flag is added then; a global one
/// does too, unless a repository-less arch-scoped enable beats it
/// on that architecture — then the repository-wide disable is
/// added, because it outscores the enable.
fn disable_build_flag_for(flags: &[BuildFlag], name: &str) -> (Vec<BuildFlag>, bool) {
    let mut out: Vec<BuildFlag> = flags
        .iter()
        .filter(|flag| !(flag.enabled && flag.repository.as_deref() == Some(name)))
        .cloned()
        .collect();
    let removed = out.len() != flags.len();
    let already_disabled = out.iter().any(|flag| {
        !flag.enabled && flag.repository.as_deref() == Some(name) && flag.arch.is_none()
    });
    // A global disable covers the repository only when no
    // repository-less arch-scoped enable beats it on that
    // architecture (an enable scores 2, the global disable 1) —
    // and only when the enable itself wins there: an arch disable
    // on the same architecture, repository-less (3) or for this
    // repository (7), outscores it, so the repository is already
    // disabled everywhere and no flag is added.
    let has_repo_less_arch_enable = out.iter().any(|flag| {
        flag.enabled
            && flag.repository.is_none()
            && flag.arch.is_some()
            && !out.iter().any(|other| {
                !other.enabled
                    && other.arch.as_deref() == flag.arch.as_deref()
                    && (other.repository.is_none() || other.repository.as_deref() == Some(name))
            })
    });
    let globally_disabled = !has_repo_less_arch_enable
        && out
            .iter()
            .any(|flag| !flag.enabled && flag.repository.is_none() && flag.arch.is_none());
    if already_disabled || globally_disabled {
        return (out, removed);
    }
    out.push(BuildFlag {
        enabled: false,
        repository: Some(name.to_string()),
        arch: None,
    });
    (out, true)
}

/// The build-flag list after re-enabling repository `name` for one
/// package, and whether it changed: every `<disable>` for it is
/// removed, whatever its architecture, and a repository-scoped
/// `<enable>` for it is added only when a fully-global
/// repository-less disable would otherwise still cover it — the
/// backend scores that enable (4) above the global disable (1), so
/// the carve-out holds. An arch-scoped repository-less disable
/// does not count: it is scoped to the architecture, not to this
/// repository, so no carve-out is added for it.
/// Without a fully-global disable, removing the disables is the
/// whole enable: the default is to build.
fn enable_build_flag_for(flags: &[BuildFlag], name: &str) -> (Vec<BuildFlag>, bool) {
    let mut out: Vec<BuildFlag> = flags
        .iter()
        .filter(|flag| !(!flag.enabled && flag.repository.as_deref() == Some(name)))
        .cloned()
        .collect();
    let removed = out.len() != flags.len();
    let covered_by_global = out
        .iter()
        .any(|flag| !flag.enabled && flag.repository.is_none() && flag.arch.is_none());
    if !covered_by_global {
        return (out, removed);
    }
    let already_enabled = out.iter().any(|flag| {
        flag.enabled && flag.repository.as_deref() == Some(name) && flag.arch.is_none()
    });
    if already_enabled {
        return (out, removed);
    }
    out.push(BuildFlag {
        enabled: true,
        repository: Some(name.to_string()),
        arch: None,
    });
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::obs::test_support::{FakeHttp, basic_credentials, run_test_in_subprocess};
    use crate::obs::{BuildFlag, DownloadMaster, ReleaseTarget, RepositoryDownload};

    #[test]
    fn validate_meta_url_never_echoes_userinfo() {
        // A schemeless scp-like URL strips its user the same way a
        // schemed one does; the marker must not reach the error.
        let err = validate_meta_url("git@github.com:owner/repo.git").unwrap_err();
        assert!(!err.context.contains("git@"), "{}", err.context);
        assert!(
            err.context.contains("github.com:owner/repo.git"),
            "{}",
            err.context
        );
        // Scheme-relative: the authority after `//` strips too.
        let err = validate_meta_url("//user:s3cret@github.com/owner/repo").unwrap_err();
        assert!(!err.context.contains("s3cret"), "{}", err.context);
        assert!(
            err.context.contains("//github.com/owner/repo"),
            "{}",
            err.context
        );
        // Schemeless with a credential query value: the query redacts.
        let err = validate_meta_url("host/path?token=s3cret").unwrap_err();
        assert!(!err.context.contains("s3cret"), "{}", err.context);
        assert!(err.context.contains("token=[redacted]"), "{}", err.context);
    }

    #[test]
    fn validate_meta_url_refuses_a_credentialed_url() {
        // GO verdict L2 on #1255: the set-meta result echoed a raw
        // credentialed --url in the JSON payload and the text line.
        // The write refuses it at validation instead.
        for url in [
            "https://user:s3cret@example.com/foo",
            "https://user@example.com/foo",
            "https://user%3As3cret@example.com/foo",
            "https://example.com/foo?token=s3cret",
            // A doubly encoded credentialed
            // URL nested in a path segment refuses the same way -
            // one decode leaves `%3A`/`%40` in place, so a
            // single-layer check would accept it and the error
            // would echo the marker.
            "https://api.example/r/user%253AMARKER%2540host",
            "https://host/r/https%253A%252F%252Fu%253AMARKER%2540evil",
            // A doubly encoded
            // nested URL carrying a credential query, not userinfo,
            // in a path segment - and the same shape in the fragment.
            "https://host/r/https%253A%252F%252Fevil%253Ftoken%253DMARKER",
            "https://host/r#https%253A%252F%252Fevil%253Ftoken%253DMARKER",
        ] {
            let err = validate_meta_url(url).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(!err.context.contains("s3cret"), "{}", err.context);
            assert!(!err.context.contains("user@"), "{}", err.context);
            assert!(!err.context.contains("MARKER"), "{}", err.context);
        }
        assert!(validate_meta_url("https://example.com/foo").is_ok());
        assert!(validate_meta_url("https://example.com/foo?next=bar").is_ok());
        // A benign entity-spelled path is display masking,
        // not a credential: it validates.
        assert!(validate_meta_url("https://h.example/docs/O&apos;Brien").is_ok());
        // Non-sensitive query control: a nested URL carrying a plain
        // query value is accepted.
        assert!(
            validate_meta_url("https://host/r/https%253A%252F%252Fevil%253Fnext%253Dbar").is_ok()
        );
    }

    #[test]
    fn validate_meta_url_refuses_authority_encoded_userinfo() {
        // An authority whose userinfo
        // separator is percent-encoded (`%40`, `%2540`) passed
        // validation - the sanitizer returned it byte-identical -
        // and would have been stored verbatim and echoed back.
        for url in [
            "https://user:MARKER%40host/owner/repo",
            "https://user%3AMARKER%40host/owner/repo",
            "https://user:MARKER%2540host/owner/repo",
            "https://user%253AMARKER%2540host/owner/repo",
        ] {
            let err = validate_meta_url(url).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(!err.context.contains("MARKER"), "{}", err.context);
        }
        // Control: encoded characters that are not a separator pass.
        assert!(validate_meta_url("https://ho%73t.example/owner/repo").is_ok());
    }

    #[test]
    fn validate_meta_scmsync_refuses_authority_encoded_userinfo() {
        for scmsync in [
            "https://user:MARKER%40github.com/openSUSE/foo.git",
            "https://user%3AMARKER%2540github.com/openSUSE/foo.git",
        ] {
            let err = validate_meta_scmsync(scmsync).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(!err.context.contains("MARKER"), "{}", err.context);
        }
    }

    #[test]
    fn validate_meta_scmsync_refuses_a_credentialed_url() {
        // Same L2, the --scmsync half: `normalize_repo_url` strips
        // userinfo for comparison, so a credentialed scmsync would
        // otherwise pass validation and be stored verbatim.
        for scmsync in [
            "https://user:s3cret@github.com/openSUSE/foo.git",
            "https://user%3As3cret@github.com/openSUSE/foo.git",
            "https://github.com/openSUSE/foo?token=s3cret",
            // Same double-encoding gap in
            // a path segment of the scmsync URL.
            "https://github.com/openSUSE/foo.git/r/user%253AMARKER%2540host",
            // Same credential-query
            // gap in a path segment of the scmsync URL.
            "https://github.com/openSUSE/foo.git/r/https%253A%252F%252Fevil%253Ftoken%253DMARKER",
        ] {
            let err = validate_meta_scmsync(scmsync).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(!err.context.contains("s3cret"), "{}", err.context);
            assert!(!err.context.contains("MARKER"), "{}", err.context);
        }
        assert!(validate_meta_scmsync("https://github.com/openSUSE/foo.git").is_ok());
        // A malformed scmsync still refuses as invalid, not as
        // credentialed.
        assert!(validate_meta_scmsync("not a scmsync url").is_err());
    }

    const PROJECT_META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><description>Old description</description><lock><enable/></lock><person userid=\"alice\" role=\"maintainer\"/><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><build><disable/></build></project>";

    const PACKAGE_META: &str = "<package name=\"foo\" project=\"home:scarabeus_iv\"><title>Old title</title><description>Old description</description><url>https://example.com/old</url><scmsync>https://github.com/openSUSE/foo.git</scmsync><releasename>foo</releasename><devel project=\"devel:languages:python\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>";

    fn project_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    fn replacement_repository() -> Repository {
        Repository {
            name: "openSUSE_Leap_15.6".to_string(),
            arch: vec!["x86_64".to_string()],
            paths: vec![("openSUSE:Leap:15.6".to_string(), "standard".to_string())],
            rebuild: None,
            block: None,
            linkedbuild: None,
            downloads: vec![],
            release_targets: vec![],
            hostsystem: vec![],
        }
    }

    fn set_project_meta_replacing_repositories_is_refused(fetched: &str) {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            fetched,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(fetched).unwrap();
        meta.repositories = vec![replacement_repository()];
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    fn set_project_meta_fails_closed_on_a_duplicate_download_child(fetched: &str, child: &str) {
        // The fetched meta never reaches the rewrite refusal: the
        // parse rejects the duplicate first, so the write fails
        // closed with a server error and no PUT happens.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            fetched,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories = vec![replacement_repository()];
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context
                .contains(&format!("duplicate <{child}> in <download>")),
            "{}",
            err.context
        );
        assert!(http.put_calls().is_empty());
    }

    fn set_project_meta_fails_closed_on_content_inside_an_attribute_only_child(
        fetched: &str,
        child: &str,
        element: &str,
        what: &str,
    ) {
        // The fetched meta never reaches the rewrite refusal: the
        // parse rejects the content inside the attribute-only child
        // first, so the write fails closed with a server error and
        // no PUT happens.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            fetched,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories = vec![replacement_repository()];
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context
                .contains(&format!("{what} in <{child}> in <{element}>")),
            "{}",
            err.context
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_puts_only_the_changed_title_and_keeps_the_rest() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].0,
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta"
        );
        assert!(puts[0].2);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<title>New title</title>"));
        assert!(rendered.contains("<description>Old description</description>"));
        assert!(rendered.contains("<lock><enable/></lock>"));
        assert!(rendered.contains("<person userid=\"alice\" role=\"maintainer\"/>"));
        assert!(rendered.contains("<repository name=\"openSUSE_Tumbleweed\">"));
        assert!(rendered.contains("<build><disable/></build>"));
    }

    #[test]
    fn set_project_meta_guard_merges_a_concurrent_disjoint_edit() {
        // The typed project-meta write guards like the package
        // one: a concurrent description edit survives this
        // edit's title change instead of being overwritten.
        let fresh = PROJECT_META.replace(
            "<description>Old description</description>",
            "<description>Concurrent description</description>",
        );
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                &[PROJECT_META, &fresh, &fresh],
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.title = Some("New title".to_string());
        client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap();
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0].1.contains("<title>New title</title>"),
            "{}",
            puts[0].1
        );
        assert!(
            puts[0]
                .1
                .contains("<description>Concurrent description</description>"),
            "{}",
            puts[0].1
        );
    }

    #[test]
    fn set_project_meta_guard_conflicts_on_a_concurrent_same_field_edit() {
        let fresh = PROJECT_META.replace(
            "<title>Old title</title>",
            "<title>Concurrent title</title>",
        );
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                &[PROJECT_META, &fresh],
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.title = Some("New title".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ProjectMetaChanged);
        assert!(err.context.contains("title"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_from_snapshot_puts_the_merged_change() {
        // The merge and the write share one snapshot: the caller
        // reads once and merges onto it; the write's only further
        // read is the guard re-read immediately before the PUT,
        // which here matches the snapshot.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let (body, mut meta) = client.read_project_meta("home:scarabeus_iv").unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_project_meta_from_snapshot(
                    "home:scarabeus_iv",
                    &meta,
                    &DryRun::new(false),
                    &body
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 2);
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<title>New title</title>"));
        assert!(rendered.contains("<description>Old description</description>"));
    }

    #[test]
    fn set_project_meta_from_snapshot_dry_run_plans_the_skip_from_the_same_snapshot() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let (body, meta) = client.read_project_meta("home:scarabeus_iv").unwrap();
        let dry = DryRun::new(true);
        assert!(
            client
                .set_project_meta_from_snapshot("home:scarabeus_iv", &meta, &dry, &body)
                .is_ok()
        );
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would skip: project meta of home:scarabeus_iv already matches"
                    .to_string()
            ]
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_from_snapshot_dry_run_skips_an_unchanged_held_kind_outside_the_local_set() {
        // A kind the server holds outside the local set (gained
        // after the local list was written) round-trips: the flag
        // naming the held value is a no-op, never re-validated —
        // the same rule the devel check follows. Only a kind the
        // write would change is validated.
        const HELD: &str = "<project name=\"home:scarabeus_iv\" kind=\"bogus-kind\"><title>Old title</title><devel project=\"not a project\"/></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            HELD,
        );
        let client = project_client(&http);
        let (body, meta) = client.read_project_meta("home:scarabeus_iv").unwrap();
        assert_eq!(meta.kind.as_deref(), Some("bogus-kind"));
        assert_eq!(meta.devel.as_deref(), Some("not a project"));
        let dry = DryRun::new(true);
        assert!(
            client
                .set_project_meta_from_snapshot("home:scarabeus_iv", &meta, &dry, &body)
                .is_ok()
        );
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would skip: project meta of home:scarabeus_iv already matches"
                    .to_string()
            ]
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn validate_roles_refuses_an_unknown_role() {
        let err = validate_roles(
            &[NamedRole {
                name: "alice".to_string(),
                role: "admin".to_string(),
                email: None,
                realname: None,
            }],
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            "invalid OBS role \"admin\" for person \"alice\"; roles are maintainer, bugowner, reviewer, downloader, reader"
        );
    }

    #[test]
    fn validate_roles_refuses_an_unknown_group_role() {
        let err = validate_roles(
            &[],
            &[NamedRole {
                name: "team".to_string(),
                role: "wizard".to_string(),
                email: None,
                realname: None,
            }],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            "invalid OBS role \"wizard\" for group \"team\"; roles are maintainer, bugowner, reviewer, downloader, reader"
        );
    }

    #[test]
    fn validate_roles_refuses_an_empty_role() {
        let err = validate_roles(
            &[NamedRole {
                name: "alice".to_string(),
                role: String::new(),
                email: None,
                realname: None,
            }],
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            "invalid OBS role \"\" for person \"alice\"; roles are maintainer, bugowner, reviewer, downloader, reader"
        );
    }

    #[test]
    fn validate_roles_refuses_an_invalid_name() {
        let err = validate_roles(
            &[NamedRole {
                name: "alice!".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.context, "invalid OBS person name: \"alice!\"");
        let err = validate_roles(
            &[],
            &[NamedRole {
                name: "team!".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.context, "invalid OBS group name: \"team!\"");
    }

    #[test]
    fn validate_roles_accepts_the_local_roles() {
        for role in ["maintainer", "bugowner", "reviewer", "downloader", "reader"] {
            assert!(
                validate_roles(
                    &[NamedRole {
                        name: "alice".to_string(),
                        role: role.to_string(),
                        email: None,
                        realname: None,
                    }],
                    &[],
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn set_project_meta_with_an_unknown_role_fails_before_any_write() {
        // A changed role is validated after the detection read, so an
        // ungrantable role fails before any PUT — the read runs, so
        // the retained rule can tell a changed role from a held one.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.persons.push(NamedRole {
            name: "bob".to_string(),
            role: "admin".to_string(),
            email: None,
            realname: None,
        });
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("invalid OBS role \"admin\""),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_clears_a_field_the_new_meta_omits() {
        // The whole-file write: a from-file-shaped meta carries a
        // new title and no description, so the PUT carries the new
        // title and no description element — the omitted field is
        // cleared, not kept.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.title = Some("New title".to_string());
        meta.description = None;
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<title>New title</title>"));
        assert!(
            !rendered.contains("<description>"),
            "the PUT must omit the cleared description: {rendered}"
        );
        assert!(rendered.contains("<lock><enable/></lock>"));
        assert!(rendered.contains("<person userid=\"alice\" role=\"maintainer\"/>"));
    }

    #[test]
    fn set_project_meta_from_file_with_maintenance_adds_it() {
        // Issue #967: a from-file meta carrying <maintenance/> and
        // kind="maintenance" must reach the server.
        const FILE_META: &str = "<project name=\"home:scarabeus_iv\" kind=\"maintenance\"><title>Old title</title><description>Old description</description><lock><enable/></lock><person userid=\"alice\" role=\"maintainer\"/><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><build><disable/></build><maintenance><maintains project=\"openSUSE:Factory\"/></maintenance></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let meta = parse_project_meta(FILE_META).unwrap();
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(
            rendered
                .contains("<maintenance><maintains project=\"openSUSE:Factory\"/></maintenance>"),
            "the PUT must carry the maintenance element from the file: {rendered}"
        );
        assert!(
            rendered.contains("kind=\"maintenance\""),
            "the PUT must carry the kind attribute from the file: {rendered}"
        );
    }

    #[test]
    fn set_project_meta_with_a_kind_change_puts_the_kind() {
        // Issue #967: marking a project a maintenance project is a
        // kind change on the same meta PUT — the kind attribute is
        // written when it changes, like the title.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.kind = Some("maintenance".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0].1.contains("kind=\"maintenance\""),
            "the PUT must carry the changed kind: {}",
            puts[0].1
        );
    }

    #[test]
    fn set_project_meta_with_an_invalid_kind_fails_before_the_put() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.kind = Some("bogus-kind".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("bogus-kind"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_with_an_explicit_standard_kind_puts_nothing() {
        // The server omits kind="standard" on read, so an explicit
        // `standard` never converges: it is normalized to absent
        // before compare+write, and a write carrying it PUTs nothing.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.kind = Some("standard".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_with_standard_kind_removes_a_maintenance_kind_once() {
        // An explicit `standard` against a server kind of
        // `maintenance` removes the attribute with exactly one PUT,
        // and a second run then converges: the normalized kind
        // matches the absent one.
        const WITH_MAINTENANCE_KIND: &str = "<project name=\"home:scarabeus_iv\" kind=\"maintenance\"><title>Old title</title></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                WITH_MAINTENANCE_KIND,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(WITH_MAINTENANCE_KIND).unwrap();
        meta.kind = Some("standard".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            !puts[0].1.contains("kind="),
            "the PUT must remove the kind attribute: {}",
            puts[0].1
        );
        // Second run, against the document the PUT left behind:
        // the kind is absent now, so the same write PUTs nothing.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            &puts[0].1,
        );
        let client = project_client(&http);
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_with_an_explicit_standard_kind_on_the_server_converges() {
        // An explicit kind="standard" never reads as changed: both
        // sides are canonical, so the write converges.
        const WITH_EXPLICIT_STANDARD: &str = "<project name=\"home:scarabeus_iv\" kind=\"standard\"><title>Old title</title></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                WITH_EXPLICIT_STANDARD,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(WITH_EXPLICIT_STANDARD).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0].1.contains("kind=\"standard\""),
            "the PUT must keep the explicit standard kind, not remove it: {}",
            puts[0].1
        );
        // Second run, same server document, nothing changed: no PUT.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            WITH_EXPLICIT_STANDARD,
        );
        let client = project_client(&http);
        let meta = parse_project_meta(WITH_EXPLICIT_STANDARD).unwrap();
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn parse_project_meta_normalizes_an_explicit_standard_kind_to_absent() {
        // Canonical form: kind "standard" is absent — the server omits
        // it on read and defaults an absent kind to standard on write
        // — so a parsed "standard" reads as no kind, on either side
        // of a compare.
        let meta = parse_project_meta(
            "<project name=\"home:scarabeus_iv\" kind=\"standard\"><title>Old title</title></project>",
        )
        .unwrap();
        assert_eq!(meta.kind, None);
    }

    #[test]
    fn set_project_meta_with_an_invalid_maintenance_entry_fails_before_the_put() {
        // A changed maintenance entry is a name: an invalid one fails before the PUT.
        for entry in ["foo/bar", " openSUSE:Factory "] {
            let http = FakeHttp::new().with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            );
            let client = project_client(&http);
            let mut meta = parse_project_meta(PROJECT_META).unwrap();
            meta.maintenance = vec![entry.to_string()];
            let err = client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.context.contains(entry.trim()), "{}", err.context);
            assert!(http.put_calls().is_empty());
        }
    }

    #[test]
    fn set_project_meta_with_a_reordered_maintenance_list_does_not_revalidate_retained_entries() {
        // A pure reorder adds nothing, so no entry is this write's to judge.
        const WITH_LEGACY_ENTRY: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><maintenance><maintains project=\"openSUSE:Factory\"/><maintains project=\"legacy/project\"/></maintenance></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                WITH_LEGACY_ENTRY,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(WITH_LEGACY_ENTRY).unwrap();
        meta.maintenance.reverse();
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn set_project_meta_with_a_retained_invalid_maintenance_entry_puts_nothing() {
        // A byte-identical from-file write is a no-op: no entry is added, so nothing is judged.
        const WITH_LEGACY_ENTRY: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><maintenance><maintains project=\"openSUSE:Factory\"/><maintains project=\"legacy/project\"/></maintenance></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            WITH_LEGACY_ENTRY,
        );
        let client = project_client(&http);
        let meta = parse_project_meta(WITH_LEGACY_ENTRY).unwrap();
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_with_a_retained_invalid_devel_puts_nothing() {
        // Same rule for devel: a retained value is never re-validated.
        const WITH_LEGACY_DEVEL: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><devel project=\"legacy/project\"/></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            WITH_LEGACY_DEVEL,
        );
        let client = project_client(&http);
        let meta = parse_project_meta(WITH_LEGACY_DEVEL).unwrap();
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn set_project_meta_with_a_retained_invalid_role_puts_only_the_title_change() {
        // Same rule for roles: a retained role is never re-validated —
        // a role the server holds outside the local five must not block
        // a write that leaves the role alone.
        const WITH_RETAINED_ROLE: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><person userid=\"bob\" role=\"admin\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                WITH_RETAINED_ROLE,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(WITH_RETAINED_ROLE).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("New title"));
        assert!(puts[0].1.contains("userid=\"bob\""));
    }

    #[test]
    fn set_project_meta_with_an_invalid_devel_fails_before_the_put() {
        // A changed devel is validated before the PUT, like a changed maintenance entry.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.devel = Some("foo/bar".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("foo/bar"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_with_maintenance_cleared_removes_the_element() {
        const WITH_MAINTENANCE: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><maintenance><maintains project=\"openSUSE:Factory\"/></maintenance></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                WITH_MAINTENANCE,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(WITH_MAINTENANCE).unwrap();
        assert_eq!(meta.maintenance, vec!["openSUSE:Factory".to_string()]);
        meta.maintenance = Vec::new();
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            !puts[0].1.contains("<maintenance>"),
            "the PUT must drop the cleared maintenance element: {}",
            puts[0].1
        );
    }

    #[test]
    fn set_project_meta_leaves_an_unchanged_kind_alone() {
        // An unchanged kind is never re-validated, so a kind the
        // server gains later cannot block an unrelated write.
        const WITH_KIND: &str = "<project name=\"home:scarabeus_iv\" kind=\"future-kind\"><title>Old title</title></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            WITH_KIND,
        );
        let client = project_client(&http);
        let meta = parse_project_meta(WITH_KIND).unwrap();
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn validate_project_kind_accepts_the_server_kinds_only() {
        for kind in [
            "standard",
            "maintenance",
            "maintenance_incident",
            "maintenance_release",
        ] {
            assert!(validate_project_kind(kind).is_ok(), "{kind}");
        }
        let err = validate_project_kind("bogus-kind").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("bogus-kind"), "{}", err.context);
    }

    const PROJECT_META_WITH_FULL_REPOSITORY: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\" rebuild=\"local\" block=\"never\" linkedbuild=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><archfilter>x86_64</archfilter><master url=\"https://master.example.com\" sslfingerprint=\"AB:CD\"/><pubkey>key-material</pubkey></download><download arch=\"aarch64\" url=\"https://other.example.com\" repotype=\"rpmmd\"/><releasetarget project=\"openSUSE:Leap:15.6\" repository=\"standard\" trigger=\"manual\"/><releasetarget project=\"openSUSE:Leap:15.5\" repository=\"ports\"/><hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";

    const PROJECT_META_WITH_BASE_REPOSITORY: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><base project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";

    const PROJECT_META_WITH_UNKNOWN_ATTRIBUTE: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\" foo=\"bar\"><arch>x86_64</arch></repository></project>";

    const PROJECT_META_WITH_TWO_REPOSITORIES: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><repository name=\"openSUSE_Leap_15.6\" rebuild=\"bogus\"><arch>x86_64</arch><path project=\"openSUSE:Leap:15.6\" repository=\"standard\"/></repository></project>";

    #[test]
    fn set_project_meta_replaces_a_repository_that_carries_all_settings() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META_WITH_FULL_REPOSITORY,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories = vec![Repository {
            name: "openSUSE_Leap_15.6".to_string(),
            arch: vec!["x86_64".to_string()],
            paths: vec![("openSUSE:Leap:15.6".to_string(), "standard".to_string())],
            rebuild: Some("direct".to_string()),
            block: Some("local".to_string()),
            linkedbuild: Some("localdep".to_string()),
            downloads: vec![RepositoryDownload {
                arch: Some("x86_64".to_string()),
                url: "https://replacement.example.com".to_string(),
                repotype: Some("rpmmd".to_string()),
                archfilter: None,
                pubkey: None,
                master: Some(DownloadMaster {
                    url: "https://replacement-master.example.com".to_string(),
                    sslfingerprint: Some("AB:CD".to_string()),
                }),
            }],
            release_targets: vec![ReleaseTarget {
                project: "openSUSE:Leap:15.5".to_string(),
                repository: "ports".to_string(),
                trigger: Some("manual".to_string()),
            }],
            hostsystem: vec![("openSUSE:Factory:ARM".to_string(), "standard".to_string())],
        }];
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("rebuild=\"direct\""));
        assert!(puts[0].1.contains("block=\"local\""));
        assert!(puts[0].1.contains("linkedbuild=\"localdep\""));
        assert!(puts[0].1.contains(
            "<download arch=\"x86_64\" url=\"https://replacement.example.com\" repotype=\"rpmmd\">"
        ));
        assert!(puts[0].1.contains(
            "<master url=\"https://replacement-master.example.com\" sslfingerprint=\"AB:CD\"/>"
        ));
        assert!(puts[0].1.contains(
            "<releasetarget project=\"openSUSE:Leap:15.5\" repository=\"ports\" trigger=\"manual\"/>"
        ));
        assert!(
            puts[0]
                .1
                .contains("<hostsystem project=\"openSUSE:Factory:ARM\" repository=\"standard\"/>")
        );
    }

    #[test]
    fn set_project_meta_keeps_repository_settings_when_they_do_not_change() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META_WITH_FULL_REPOSITORY,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("rebuild=\"local\""));
        assert!(puts[0].1.contains("block=\"never\""));
        assert!(puts[0].1.contains("linkedbuild=\"all\""));
        assert!(
            puts[0].1.contains(
                "<download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\">"
            )
        );
        assert!(puts[0].1.contains("<archfilter>x86_64</archfilter>"));
        assert!(
            puts[0]
                .1
                .contains("<master url=\"https://master.example.com\" sslfingerprint=\"AB:CD\"/>")
        );
        assert!(puts[0].1.contains("<pubkey>key-material</pubkey>"));
        assert!(puts[0].1.contains(
            "<download arch=\"aarch64\" url=\"https://other.example.com\" repotype=\"rpmmd\"/>"
        ));
        assert!(puts[0].1.contains(
            "<releasetarget project=\"openSUSE:Leap:15.6\" repository=\"standard\" trigger=\"manual\"/>"
        ));
        assert!(
            puts[0]
                .1
                .contains("<releasetarget project=\"openSUSE:Leap:15.5\" repository=\"ports\"/>")
        );
        assert!(
            puts[0]
                .1
                .contains("<hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\"/>")
        );
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_that_would_drop_settings() {
        set_project_meta_replacing_repositories_is_refused(PROJECT_META_WITH_BASE_REPOSITORY);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_attribute() {
        set_project_meta_replacing_repositories_is_refused(PROJECT_META_WITH_UNKNOWN_ATTRIBUTE);
    }

    #[test]
    fn parse_project_meta_rejects_a_download_without_url() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" repotype=\"rpmmd\"/></repository></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn set_project_meta_fails_closed_on_a_download_without_url() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" repotype=\"rpmmd\"/></repository></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.title = Some("New title".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn parse_project_meta_rejects_a_releasetarget_without_project() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><releasetarget repository=\"standard\"/></repository></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_project_meta_rejects_a_hostsystem_without_repository() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><hostsystem project=\"openSUSE:Factory\"/></repository></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_project_meta_rejects_a_master_without_url() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><master sslfingerprint=\"AB:CD\"/></download></repository></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_download_attribute() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\" foo=\"bar\"/></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_download_child() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><foo/></download></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_fails_closed_on_a_duplicate_master() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><master url=\"https://a.example.com\"/><master url=\"https://b.example.com\"/></download></repository></project>";
        set_project_meta_fails_closed_on_a_duplicate_download_child(META, "master");
    }

    #[test]
    fn set_project_meta_fails_closed_on_a_duplicate_archfilter() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><archfilter>x86_64</archfilter><archfilter>aarch64</archfilter></download></repository></project>";
        set_project_meta_fails_closed_on_a_duplicate_download_child(META, "archfilter");
    }

    #[test]
    fn set_project_meta_fails_closed_on_a_duplicate_pubkey() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><pubkey>key-one</pubkey><pubkey>key-two</pubkey></download></repository></project>";
        set_project_meta_fails_closed_on_a_duplicate_download_child(META, "pubkey");
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_a_status_child() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><status>dirty</status></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_a_crosshostarch_child() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><crosshostarch>aarch64</crosshostarch></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_a_self_closing_repository_with_an_unknown_attribute()
     {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\" foo=\"bar\"/></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_releasetarget_attribute() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><releasetarget project=\"openSUSE:Leap:15.6\" repository=\"standard\" foo=\"bar\"/></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_hostsystem_attribute() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\" foo=\"bar\"/></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_path_attribute() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\" foo=\"bar\"/></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_arch_attribute() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch foo=\"bar\">x86_64</arch></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_master_attribute() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><master url=\"https://master.example.com\" foo=\"bar\"/></download></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_an_unknown_archfilter_attribute() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><archfilter foo=\"bar\">x86_64</archfilter></download></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn parse_project_meta_rejects_a_path_without_a_project() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path repository=\"snapshot\"/></repository></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_project_meta_rejects_a_path_without_a_repository() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\"/></repository></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_project_meta_rejects_a_repository_without_a_name() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository><arch>x86_64</arch></repository></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_project_meta_rejects_a_repository_with_an_empty_name() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"\"><arch>x86_64</arch></repository></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn text_has_unquoted_ignores_quotes_in_element_text() {
        // An apostrophe in element text is literal: the comment
        // after it is still found.
        assert!(text_has_unquoted(
            "<pubkey>Comment: Tom's key</pubkey><!-- a note -->",
            "<!--"
        ));
        // A marker inside a quoted attribute value is literal.
        assert!(!text_has_unquoted(
            "<download url=\"https://example.com/<!--\" />",
            "<!--"
        ));
        // A marker inside a CDATA section is opaque text.
        assert!(!text_has_unquoted(
            "<pubkey><![CDATA[<!-- not a comment -->]]></pubkey>",
            "<!--"
        ));
        assert!(!text_has_unquoted("<arch>x86_64</arch>", "<!--"));
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_a_comment_inside_a_repository() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><!-- a note --><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_a_comment_after_a_quoted_pubkey() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><pubkey>Comment: Tom's key</pubkey></download><!-- a note --><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_a_comment_inside_a_download() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><!-- a note --></download></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn parse_project_meta_rejects_stray_text_inside_a_repository() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\">junk<arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        // Refused by the parse, not by the rewrite.
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("stray text"), "{}", err.context);
    }

    #[test]
    fn parse_project_meta_rejects_cdata_inside_a_repository() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><![CDATA[junk]]><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        // Refused by the parse, not by the rewrite.
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("CDATA section"), "{}", err.context);
    }

    #[test]
    fn parse_project_meta_rejects_stray_text_inside_a_download() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\">junk<master url=\"https://master.example.com\"/></download></repository></project>";
        // Refused by the parse, not by the rewrite.
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("stray text"), "{}", err.context);
    }

    #[test]
    fn parse_project_meta_rejects_cdata_inside_a_download() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><![CDATA[junk]]><master url=\"https://master.example.com\"/></download></repository></project>";
        // Refused by the parse, not by the rewrite.
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("CDATA section"), "{}", err.context);
    }

    #[test]
    fn parse_project_meta_rejects_a_repository_hidden_in_a_comment() {
        // The project parser reads repositories with a descendant
        // scan, so a repository hidden in a comment still read as
        // real; the gate rejects it instead.
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><!-- <repository name=\"hidden\"><arch>x86_64</arch></repository> --></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("hidden <repository>"),
            "{}",
            err.context
        );
    }

    #[test]
    fn parse_project_meta_rejects_a_repository_hidden_in_an_unmodeled_child() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><foo><repository name=\"hidden\"><arch>x86_64</arch></repository></foo></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("hidden <repository>"),
            "{}",
            err.context
        );
    }

    #[test]
    fn parse_project_meta_rejects_a_title_hidden_in_a_comment() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><!-- <title>Hidden</title> --><repository name=\"openSUSE_Tumbleweed\"/></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("hidden <title>"), "{}", err.context);
    }

    #[test]
    fn parse_project_meta_rejects_a_maintenance_hidden_in_a_comment() {
        // The project parser reads maintenance with a descendant
        // scan, so a maintenance hidden in a comment still read as
        // real; the gate rejects it instead, like a hidden <devel>.
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><!-- <maintenance><maintains project=\"openSUSE:Factory\"/></maintenance> --></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("hidden <maintenance>"),
            "{}",
            err.context
        );
    }

    #[test]
    fn parse_project_meta_rejects_a_maintenance_hidden_in_an_unmodeled_child() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><lock><maintenance><maintains project=\"openSUSE:Factory\"/></maintenance></lock></project>";
        let err = parse_project_meta(META).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("hidden <maintenance>"),
            "{}",
            err.context
        );
    }

    #[test]
    fn set_project_meta_keeps_a_pretty_printed_repository() {
        const META: &str = "<project name=\"home:scarabeus_iv\">\n  <title>Old title</title>\n  <repository name=\"openSUSE_Tumbleweed\">\n    <arch>x86_64</arch>\n    <path project=\"openSUSE:Factory\" repository=\"snapshot\"/>\n  </repository>\n</project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(META).unwrap();
        meta.repositories = vec![replacement_repository()];
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn set_project_meta_refuses_a_repository_rewrite_with_a_processing_instruction_inside_a_repository()
     {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><?pi data?><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        set_project_meta_replacing_repositories_is_refused(META);
    }

    #[test]
    fn set_project_meta_keeps_a_comment_outside_the_repositories() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><!-- a note --><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(META).unwrap();
        meta.repositories = vec![replacement_repository()];
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
        assert!(http.put_calls()[0].1.contains("<!-- a note -->"));
    }

    #[test]
    fn set_project_meta_fails_closed_on_a_child_inside_a_master() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><master url=\"https://master.example.com\"><foo/></master></download></repository></project>";
        set_project_meta_fails_closed_on_content_inside_an_attribute_only_child(
            META, "master", "download", "markup",
        );
    }

    #[test]
    fn set_project_meta_fails_closed_on_text_inside_a_master() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><master url=\"https://master.example.com\">junk</master></download></repository></project>";
        set_project_meta_fails_closed_on_content_inside_an_attribute_only_child(
            META, "master", "download", "text",
        );
    }

    #[test]
    fn set_project_meta_fails_closed_on_text_inside_a_releasetarget() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><releasetarget project=\"openSUSE:Leap:15.6\" repository=\"standard\">junk</releasetarget></repository></project>";
        set_project_meta_fails_closed_on_content_inside_an_attribute_only_child(
            META,
            "releasetarget",
            "repository",
            "text",
        );
    }

    #[test]
    fn set_project_meta_fails_closed_on_text_inside_a_hostsystem() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\">junk</hostsystem></repository></project>";
        set_project_meta_fails_closed_on_content_inside_an_attribute_only_child(
            META,
            "hostsystem",
            "repository",
            "text",
        );
    }

    #[test]
    fn set_project_meta_fails_closed_on_text_inside_a_path() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\">junk</path></repository></project>";
        set_project_meta_fails_closed_on_content_inside_an_attribute_only_child(
            META,
            "path",
            "repository",
            "text",
        );
    }

    #[test]
    fn set_project_meta_rejects_an_invalid_rebuild_value() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].rebuild = Some("bogus".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_title_change_ignores_an_invalid_pre_existing_download_repotype() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\" rebuild=\"local\" block=\"never\" linkedbuild=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"banana\"><archfilter>x86_64</archfilter><master url=\"https://master.example.com\" sslfingerprint=\"AB:CD\"/><pubkey>key-material</pubkey></download><download arch=\"aarch64\" url=\"https://other.example.com\" repotype=\"rpmmd\"/><releasetarget project=\"openSUSE:Leap:15.6\" repository=\"standard\" trigger=\"manual\"/><releasetarget project=\"openSUSE:Leap:15.5\" repository=\"ports\"/><hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(META).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
        assert!(http.put_calls()[0].1.contains("repotype=\"banana\""));
    }

    #[test]
    fn set_project_meta_title_change_ignores_an_invalid_pre_existing_rebuild_value() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\" rebuild=\"bogus\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(META).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
        assert!(http.put_calls()[0].1.contains("rebuild=\"bogus\""));
    }

    #[test]
    fn set_project_meta_changing_one_repository_ignores_an_invalid_pre_existing_repository() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META_WITH_TWO_REPOSITORIES,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_TWO_REPOSITORIES).unwrap();
        meta.repositories[0].arch.push("aarch64".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("<arch>aarch64</arch>"));
        assert!(puts[0].1.contains("rebuild=\"bogus\""));
    }

    #[test]
    fn set_project_meta_changing_one_repository_ignores_a_pre_existing_duplicate_name() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><repository name=\"dup\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><repository name=\"dup\"><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(META).unwrap();
        meta.repositories[0].arch.push("aarch64".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1.matches("<repository name=\"dup\">").count(),
            2,
            "the pre-existing duplicate renders back unchanged: {}",
            puts[0].1
        );
    }

    #[test]
    fn set_project_meta_rejects_a_write_that_introduces_a_duplicate_repository_name() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_TWO_REPOSITORIES,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_TWO_REPOSITORIES).unwrap();
        meta.repositories[0].name = "openSUSE_Leap_15.6".to_string();
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_an_invalid_linkedbuild_value() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].linkedbuild = Some("bogus".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_an_empty_download_url() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].downloads[0].url = String::new();
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("has an empty url"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_duplicate_architectures() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].arch.push("X86_64".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_an_invalid_hostsystem() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].hostsystem =
            vec![("bad project!".to_string(), "standard".to_string())];
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_accepts_blank_rebuild_block_and_linkedbuild_values() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META_WITH_FULL_REPOSITORY,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].rebuild = Some(String::new());
        meta.repositories[0].block = Some(String::new());
        meta.repositories[0].linkedbuild = Some(String::new());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn set_project_meta_rejects_a_download_arch_outside_the_repository() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].downloads[0].arch = Some("i586".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_a_download_without_a_repotype() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].downloads[0].repotype = None;
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_an_unknown_download_repotype() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].downloads[0].repotype = Some("rpm-md".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_a_duplicate_download_arch() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].downloads.push(RepositoryDownload {
            arch: Some("x86_64".to_string()),
            url: "https://other.example.com".to_string(),
            repotype: Some("deb".to_string()),
            archfilter: None,
            pubkey: None,
            master: None,
        });
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_a_download_arch_that_differs_only_by_case() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        // "X86_64" is not one of the repository's architectures: the
        // membership check is case-sensitive, so a download arch that
        // differs only by case is rejected here, not by the dedup.
        // (A repository listing both casings is rejected by the
        // repository-arch check; the download dedup compares arches
        // exactly.)
        meta.repositories[0].downloads.push(RepositoryDownload {
            arch: Some("X86_64".to_string()),
            url: "https://other.example.com".to_string(),
            repotype: Some("deb".to_string()),
            archfilter: None,
            pubkey: None,
            master: None,
        });
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("is not one of the repository's architectures"),
            "{}",
            err.context
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_a_download_url_without_a_scheme() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].downloads[0].url = "example.com/no-scheme".to_string();
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_rejects_a_releasetarget_with_an_invalid_repository() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_WITH_FULL_REPOSITORY,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META_WITH_FULL_REPOSITORY).unwrap();
        meta.repositories[0].release_targets[1].repository = "not a name".to_string();
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_accepts_a_repository_without_architectures_or_paths() {
        const META_HOSTSYSTEM_ONLY: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"standard\"><hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                META_HOSTSYSTEM_ONLY,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(META_HOSTSYSTEM_ONLY).unwrap();
        assert!(meta.repositories[0].arch.is_empty());
        assert!(meta.repositories[0].paths.is_empty());
        assert_eq!(
            meta.repositories[0].hostsystem,
            vec![("openSUSE:Factory".to_string(), "snapshot".to_string())]
        );
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0]
                .1
                .contains("<hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\"/>")
        );
    }

    #[test]
    fn set_project_meta_unchanged_writes_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let meta = parse_project_meta(PROJECT_META).unwrap();
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_replaces_roles_and_repositories() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.persons = vec![NamedRole {
            name: "bob".to_string(),
            role: "bugowner".to_string(),
            email: None,
            realname: None,
        }];
        meta.groups = vec![NamedRole {
            name: "factory-maintainers".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        meta.repositories = vec![Repository {
            name: "openSUSE_Leap_15.6".to_string(),
            arch: vec!["x86_64".to_string()],
            paths: vec![("openSUSE:Leap:15.6".to_string(), "standard".to_string())],
            rebuild: None,
            block: None,
            linkedbuild: None,
            downloads: vec![],
            release_targets: vec![],
            hostsystem: vec![],
        }];
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<person userid=\"bob\" role=\"bugowner\"/>"));
        assert!(!rendered.contains("alice"));
        assert!(rendered.contains("<group groupid=\"factory-maintainers\" role=\"maintainer\"/>"));
        assert!(rendered.contains("<repository name=\"openSUSE_Leap_15.6\">"));
        assert!(!rendered.contains("openSUSE_Tumbleweed"));
        assert!(rendered.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn set_project_meta_dry_run_records_the_write_and_sends_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.title = Some("New title".to_string());
        let dry = DryRun::new(true);
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &dry)
                .is_ok()
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: set project meta of home:scarabeus_iv".to_string()]
        );
    }

    #[test]
    fn set_project_meta_dry_run_skips_an_unchanged_meta() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let meta = parse_project_meta(PROJECT_META).unwrap();
        let dry = DryRun::new(true);
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &dry)
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would skip: project meta of home:scarabeus_iv already matches"
                    .to_string()
            ]
        );
    }

    #[test]
    fn set_project_meta_dry_run_accepts_empty_repositories() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.repositories = vec![];
        let dry = DryRun::new(true);
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &dry)
                .is_ok()
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: set project meta of home:scarabeus_iv".to_string()]
        );
    }

    #[test]
    fn set_project_meta_dry_run_rejects_a_duplicate_repository() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.repositories.push(meta.repositories[0].clone());
        let dry = DryRun::new(true);
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn set_project_meta_dry_run_rejects_a_repository_with_invalid_settings() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.repositories[0].rebuild = Some("bogus".to_string());
        let dry = DryRun::new(true);
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn set_project_meta_dry_run_rejects_a_newly_invalid_repository_name_and_arch() {
        // Changed values are validated like the live write; retained-invalid values are ignored.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        let mut invalid = replacement_repository();
        invalid.name = "not a name".to_string();
        invalid.arch = vec!["not an arch".to_string()];
        meta.repositories = vec![invalid];
        let dry = DryRun::new(true);
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn set_project_meta_dry_run_rejects_a_title_change_with_a_newly_invalid_repository() {
        // Changed values are validated like the live write; retained-invalid values are ignored.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.title = Some("New title".to_string());
        meta.repositories[0].rebuild = Some("bogus".to_string());
        let dry = DryRun::new(true);
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn set_project_meta_dry_run_title_change_ignores_an_invalid_pre_existing_rebuild_value() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\" rebuild=\"bogus\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(META).unwrap();
        meta.title = Some("New title".to_string());
        let dry = DryRun::new(true);
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &dry)
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: set project meta of home:scarabeus_iv".to_string()]
        );
    }

    #[test]
    fn set_project_meta_dry_run_title_change_ignores_an_invalid_pre_existing_download_repotype() {
        // Changed values are validated like the live write; retained-invalid values are ignored.
        const META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\" rebuild=\"local\" block=\"never\" linkedbuild=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"banana\"><archfilter>x86_64</archfilter><master url=\"https://master.example.com\" sslfingerprint=\"AB:CD\"/><pubkey>key-material</pubkey></download><download arch=\"aarch64\" url=\"https://other.example.com\" repotype=\"rpmmd\"/><releasetarget project=\"openSUSE:Leap:15.6\" repository=\"standard\" trigger=\"manual\"/><releasetarget project=\"openSUSE:Leap:15.5\" repository=\"ports\"/><hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            META,
        );
        let client = project_client(&http);
        let mut meta = parse_project_meta(META).unwrap();
        meta.title = Some("New title".to_string());
        let dry = DryRun::new(true);
        assert!(
            client
                .set_project_meta("home:scarabeus_iv", &meta, &dry)
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: set project meta of home:scarabeus_iv".to_string()]
        );
    }

    #[test]
    fn set_project_meta_rejects_a_mismatched_meta_and_missing_credentials_without_http() {
        let http = FakeHttp::new();
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.name = "home:other".to_string();
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        use crate::auth::Credentials;
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn set_package_meta_puts_the_changed_fields_and_keeps_the_lock() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.title = Some("New title".to_string());
        meta.url = None;
        meta.devel = Some(("devel:languages:python".to_string(), "bar".to_string()));
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<title>New title</title>"));
        assert!(!rendered.contains("<url>"));
        assert!(rendered.contains("<devel project=\"devel:languages:python\" package=\"bar\"/>"));
        assert!(rendered.contains("<scmsync>https://github.com/openSUSE/foo.git</scmsync>"));
        assert!(rendered.contains("<releasename>foo</releasename>"));
        assert!(rendered.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn meta_writes_refuse_a_duplicate_flag_element() {
        // A duplicated publish element in the fetched meta
        // must not ride into a typed package or project meta
        // PUT, in dry-run detection or live.
        let package_meta = PACKAGE_META.replace(
            "</package>",
            "<publish><disable/></publish><publish><enable/></publish></package>",
        );
        let project_meta = PROJECT_META.replace(
            "</project>",
            "<publish><disable/></publish><publish><enable/></publish></project>",
        );
        for dry in [false, true] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                    &package_meta,
                )
                .with_put(
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                    "<status code=\"ok\" />",
                );
            let client = project_client(&http);
            let mut meta = parse_package_meta(PACKAGE_META).unwrap();
            meta.title = Some("New title".to_string());
            let err = client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(dry),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert!(
                err.to_string().contains("duplicate <publish>"),
                "package dry={dry}: {err}"
            );
            assert!(
                !err.is_ambiguous_mutation_failure(),
                "package dry={dry}: {err}"
            );
            assert!(http.put_calls().is_empty(), "package dry={dry}");

            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                    &project_meta,
                )
                .with_put(
                    "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                    "<status code=\"ok\" />",
                );
            let client = project_client(&http);
            let mut meta = parse_project_meta(PROJECT_META).unwrap();
            meta.title = Some("New title".to_string());
            let err = client
                .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(dry))
                .unwrap_err();
            assert!(
                err.to_string().contains("duplicate <publish>"),
                "project dry={dry}: {err}"
            );
            assert!(
                !err.is_ambiguous_mutation_failure(),
                "project dry={dry}: {err}"
            );
            assert!(http.put_calls().is_empty(), "project dry={dry}");
        }
    }

    #[test]
    fn set_package_meta_from_snapshot_puts_the_merged_change() {
        // The merge and the write share one snapshot: the caller
        // reads once and merges onto it; the write's only further
        // read is the guard re-read immediately before the PUT,
        // which here matches the snapshot, so the merged change
        // PUTs as computed.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let (body, mut meta) = client
            .read_package_meta("home:scarabeus_iv", "foo")
            .unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_package_meta_from_snapshot(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                    &body,
                )
                .is_ok()
        );
        // The caller's read plus the guard re-read.
        assert_eq!(http.get_calls().len(), 2);
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<title>New title</title>"));
        assert!(rendered.contains("<description>Old description</description>"));
    }

    #[test]
    fn set_package_meta_guard_merges_a_concurrent_disjoint_edit() {
        // A concurrent description edit lands between the
        // snapshot read and the guard re-read: the three-way
        // merge keeps it and applies this edit's title, instead
        // of PUTting the stale snapshot over it.
        let fresh = PACKAGE_META.replace(
            "<description>Old description</description>",
            "<description>Concurrent description</description>",
        );
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &[PACKAGE_META, &fresh, &fresh],
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.title = Some("New title".to_string());
        client
            .set_package_meta(
                "home:scarabeus_iv",
                "foo",
                &meta,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        // Snapshot read, guard re-read, re-guard of the merge.
        assert_eq!(http.get_calls().len(), 3);
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0].1.contains("<title>New title</title>"),
            "{}",
            puts[0].1
        );
        assert!(
            puts[0]
                .1
                .contains("<description>Concurrent description</description>"),
            "{}",
            puts[0].1
        );
        assert!(
            puts[0].1.contains("<lock><enable/></lock>"),
            "{}",
            puts[0].1
        );
    }

    #[test]
    fn merge_package_meta_doc_conflicts_on_an_unreparseable_desired_segment() {
        // The document scanner tolerates an unmatched nested
        // close inside a child, so this desired title parses
        // as a segment of the package document but does not
        // re-parse as a title element of its own. The merge
        // must report the title as a conflict, never panic
        // on the failed replacement.
        let base = XmlDoc::parse(
            "<package name=\"foo\" project=\"test:factory\"><title>Old</title></package>",
        )
        .unwrap();
        let desired = XmlDoc::parse(
            "<package name=\"foo\" project=\"test:factory\"><title>a</x></title></package>",
        )
        .unwrap();
        let fresh = base.clone();
        assert_eq!(
            merge_package_meta_doc_three_way(&base, &desired, &fresh),
            Err(vec!["title".to_string()])
        );
    }

    #[test]
    fn set_package_meta_guard_conflicts_on_a_concurrent_same_field_edit() {
        // Both sides changed the scmsync differently — the
        // concurrent-convert race: the guard refuses with
        // PackageMetaChanged naming the field, and nothing is
        // PUT over the winner.
        let fresh = PACKAGE_META.replace(
            "https://github.com/openSUSE/foo.git",
            "https://src.opensuse.org/winner/foo#main",
        );
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &[PACKAGE_META, &fresh],
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.scmsync = Some("https://src.opensuse.org/loser/foo#main".to_string());
        let err = client
            .set_package_meta(
                "home:scarabeus_iv",
                "foo",
                &meta,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PackageMetaChanged);
        assert!(err.context.contains("scmsync"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_guard_gives_up_after_three_changing_re_reads() {
        // The meta keeps changing disjointly across every
        // guard attempt: bounded at three re-reads, then
        // PackageMetaChanged with nothing PUT — never an
        // unbounded merge loop, never a stale overwrite.
        let fresh = |description: &str| {
            PACKAGE_META.replace(
                "<description>Old description</description>",
                &format!("<description>{description}</description>"),
            )
        };
        let (one, two, three) = (fresh("One"), fresh("Two"), fresh("Three"));
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &[PACKAGE_META, &one, &two, &three],
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.title = Some("New title".to_string());
        let err = client
            .set_package_meta(
                "home:scarabeus_iv",
                "foo",
                &meta,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PackageMetaChanged);
        assert_eq!(http.get_calls().len(), 4);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_from_snapshot_dry_run_plans_the_skip_from_the_same_snapshot() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let client = project_client(&http);
        let (body, meta) = client
            .read_package_meta("home:scarabeus_iv", "foo")
            .unwrap();
        let dry = DryRun::new(true);
        assert!(
            client
                .set_package_meta_from_snapshot(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &dry,
                    DevelGuardBypass::Enforce,
                    &body,
                )
                .is_ok()
        );
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would skip: package meta of home:scarabeus_iv/foo already matches"
                    .to_string()
            ]
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_puts_build_flags_and_keeps_the_lock() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.build = vec![
            BuildFlag {
                enabled: false,
                repository: Some("openSUSE_Leap_15.6".to_string()),
                arch: None,
            },
            BuildFlag {
                enabled: true,
                repository: Some("openSUSE_Tumbleweed".to_string()),
                arch: Some("x86_64".to_string()),
            },
        ];
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains(
            "<build><disable repository=\"openSUSE_Leap_15.6\"/><enable repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\"/></build>"
        ));
        assert!(rendered.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn set_package_meta_clearing_build_flags_removes_the_build_element() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Leap_15.6\"/></build></package>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_build,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let meta = parse_package_meta(PACKAGE_META).unwrap();
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(!puts[0].1.contains("<build"));
        assert!(puts[0].1.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn set_package_meta_replacing_build_flags_keeps_the_position() {
        let with_build = PACKAGE_META.replace(
            "<lock>",
            "<build><disable repository=\"old\"/></build><lock>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_build,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(&with_build).unwrap();
        meta.build = vec![BuildFlag {
            enabled: true,
            repository: Some("openSUSE_Tumbleweed".to_string()),
            arch: None,
        }];
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<build><enable repository=\"openSUSE_Tumbleweed\"/></build>"));
        assert!(!rendered.contains("repository=\"old\""));
        assert!(rendered.contains("<lock><enable/></lock>"));
        assert!(rendered.find("<build>").unwrap() < rendered.find("<lock>").unwrap());
    }

    #[test]
    fn set_package_meta_with_unchanged_build_flags_writes_nothing() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Leap_15.6\"/></build></package>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_build,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let meta = parse_package_meta(&with_build).unwrap();
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_refuses_an_invalid_changed_url() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.url = Some("example.com/no-scheme".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("has no scheme"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_project_meta_accepts_a_single_segment_scmsync() {
        // The server stores a scmsync URL whose path names one segment: the
        // meta validation must not demand the owner/repo shape.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.scmsync = Some("https://live.example-1/repo.git#main".to_string());
        client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap();
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn set_project_meta_refuses_an_invalid_changed_scmsync() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_project_meta(PROJECT_META).unwrap();
        meta.scmsync = Some("not a scmsync url".to_string());
        let err = client
            .set_project_meta("home:scarabeus_iv", &meta, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("scmsync"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_refuses_an_invalid_changed_devel_package() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.devel = Some((
            "devel:languages:python".to_string(),
            "bad package".to_string(),
        ));
        let err = client
            .set_package_meta(
                "home:scarabeus_iv",
                "foo",
                &meta,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("invalid OBS package name"),
            "{}",
            err.context
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_refuses_an_invalid_changed_build_flag() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.build = vec![build_flag(false, Some("bad name"), None)];
        let err = client
            .set_package_meta(
                "home:scarabeus_iv",
                "foo",
                &meta,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("invalid OBS repository name"),
            "{}",
            err.context
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_keeps_a_pre_existing_invalid_build_flag() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"bad name\"/></build></package>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_build,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(&with_build).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("repository=\"bad name\""));
    }
    #[test]
    fn set_package_meta_with_a_retained_invalid_role_puts_only_the_title_change() {
        // Same rule for roles on packages: a retained role outside the
        // local five must not block a write that leaves the role alone.
        let with_role = PACKAGE_META.replace(
            "</package>",
            "<person userid=\"bob\" role=\"admin\"/></package>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_role,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(&with_role).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("New title"));
        assert!(puts[0].1.contains("userid=\"bob\""));
    }

    #[test]
    fn set_package_meta_refuses_unmodeled_build_content() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Tumbleweed\"/><foo/></build></package>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_build,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(&with_build).unwrap();
        meta.build = vec![build_flag(true, Some("openSUSE_Tumbleweed"), None)];
        let err = client
            .set_package_meta(
                "home:scarabeus_iv",
                "foo",
                &meta,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("<foo>"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_refuses_a_comment_inside_a_build_flag() {
        // The child walk never descends into a flag, so a comment inside one is
        // missed unless the gate scans the whole block.
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Tumbleweed\"><!-- keep this note --></disable></build></package>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_build,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(&with_build).unwrap();
        meta.build = vec![build_flag(true, Some("openSUSE_Tumbleweed"), None)];
        let err = client
            .set_package_meta(
                "home:scarabeus_iv",
                "foo",
                &meta,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("XML comments in <build>"),
            "{}",
            err.context
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_refuses_a_processing_instruction_inside_a_build_flag() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><enable repository=\"openSUSE_Tumbleweed\"><?pi data?></enable></build></package>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_build,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(&with_build).unwrap();
        meta.build = vec![build_flag(false, Some("openSUSE_Tumbleweed"), None)];
        let err = client
            .set_package_meta(
                "home:scarabeus_iv",
                "foo",
                &meta,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("processing instructions in <build>"),
            "{}",
            err.context
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_keeps_unmodeled_build_content_when_flags_are_unchanged() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Tumbleweed\"/><foo/></build></package>",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                &with_build,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(&with_build).unwrap();
        meta.title = Some("New title".to_string());
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("<foo/>"));
    }

    fn package_repo_http(package_meta: &str) -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                package_meta,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            )
    }

    fn build_flag(enabled: bool, repository: Option<&str>, arch: Option<&str>) -> BuildFlag {
        BuildFlag {
            enabled,
            repository: repository.map(str::to_string),
            arch: arch.map(str::to_string),
        }
    }

    #[test]
    fn disable_package_repository_puts_the_flag_and_reports_a_change() {
        let http = package_repo_http(PACKAGE_META);
        let client = project_client(&http);
        assert!(
            client
                .disable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .expect("disable a repository for the package")
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].0,
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta"
        );
        assert!(
            puts[0]
                .1
                .contains("<build><disable repository=\"openSUSE_Tumbleweed\"/></build>")
        );
        assert!(puts[0].1.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn disable_package_repository_already_disabled_writes_nothing() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Tumbleweed\"/></build></package>",
        );
        let http = package_repo_http(&with_build);
        let client = project_client(&http);
        assert!(
            !client
                .disable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .expect("disabling an already-disabled repository is not an error")
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn disable_package_repository_unknown_repository_is_an_error() {
        let http = package_repo_http(PACKAGE_META);
        let client = project_client(&http);
        let err = client
            .disable_package_repository(
                "home:scarabeus_iv",
                "foo",
                "does-not-exist",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("does-not-exist"));
        assert!(err.to_string().contains("openSUSE_Tumbleweed"));
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn disable_package_repository_dry_run_writes_nothing() {
        let http = package_repo_http(PACKAGE_META);
        let client = project_client(&http);
        let dry = DryRun::new(true);
        assert!(
            !client
                .disable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .expect("dry-run disable is not an error")
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: disable repository openSUSE_Tumbleweed for package home:scarabeus_iv/foo".to_string()]
        );
    }

    #[test]
    fn disable_package_repository_dry_run_skips_a_repository_already_disabled() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Tumbleweed\"/></build></package>",
        );
        let http = package_repo_http(&with_build);
        let client = project_client(&http);
        let dry = DryRun::new(true);
        assert!(
            !client
                .disable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .expect("dry-run disable is not an error")
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would skip: repository openSUSE_Tumbleweed already disabled for package home:scarabeus_iv/foo".to_string()]
        );
    }

    #[test]
    fn disable_package_repository_dry_run_skip_names_the_bypass_when_set() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Tumbleweed\"/></build></package>",
        );
        let http = package_repo_http(&with_build);
        let client = project_client(&http);
        let dry = DryRun::new(true);
        assert!(
            !client
                .disable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &dry,
                    DevelGuardBypass::Bypass,
                )
                .expect("dry-run disable is not an error")
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would skip: repository openSUSE_Tumbleweed already disabled for package home:scarabeus_iv/foo (bypass-devel-guard)".to_string()]
        );
    }

    #[test]
    fn enable_package_repository_dry_run_records_the_write_and_sends_nothing() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Tumbleweed\"/></build></package>",
        );
        let http = package_repo_http(&with_build);
        let client = project_client(&http);
        let dry = DryRun::new(true);
        assert!(
            client
                .enable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: enable repository openSUSE_Tumbleweed for package home:scarabeus_iv/foo".to_string()]
        );
    }

    #[test]
    fn disable_package_repository_rejects_invalid_input_and_missing_credentials_without_http() {
        let http = FakeHttp::new();
        let client = project_client(&http);
        let dry_run = DryRun::new(false);
        assert_eq!(
            client
                .disable_package_repository(
                    "bad/project",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            client
                .disable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "bad/name",
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        use crate::auth::Credentials;
        let err = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::None,
        )
        .err()
        .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn enable_package_repository_removes_the_flag_and_reports_a_change() {
        let with_build = PACKAGE_META.replace(
            "</package>",
            "<build><disable repository=\"openSUSE_Tumbleweed\"/></build></package>",
        );
        let http = package_repo_http(&with_build);
        let client = project_client(&http);
        assert!(
            client
                .enable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .expect("enable a disabled repository for the package")
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(!puts[0].1.contains("<build>"));
        assert!(puts[0].1.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn enable_package_repository_not_disabled_writes_nothing() {
        let http = package_repo_http(PACKAGE_META);
        let client = project_client(&http);
        assert!(
            !client
                .enable_package_repository(
                    "home:scarabeus_iv",
                    "foo",
                    "openSUSE_Tumbleweed",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .expect("enabling a repository that is not disabled is not an error")
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn enable_package_repository_unknown_repository_is_an_error() {
        let http = package_repo_http(PACKAGE_META);
        let client = project_client(&http);
        let err = client
            .enable_package_repository(
                "home:scarabeus_iv",
                "foo",
                "does-not-exist",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn disable_build_flag_for_adds_the_flag_and_removes_the_enable() {
        let (flags, changed) = disable_build_flag_for(
            &[build_flag(true, Some("openSUSE_Tumbleweed"), None)],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert_eq!(
            flags,
            vec![build_flag(false, Some("openSUSE_Tumbleweed"), None)]
        );
        let (flags, changed) = disable_build_flag_for(&[], "openSUSE_Tumbleweed");
        assert!(changed);
        assert_eq!(
            flags,
            vec![build_flag(false, Some("openSUSE_Tumbleweed"), None)]
        );
    }

    #[test]
    fn disable_build_flag_for_is_a_no_op_when_already_disabled() {
        let (flags, changed) = disable_build_flag_for(
            &[build_flag(false, Some("openSUSE_Tumbleweed"), None)],
            "openSUSE_Tumbleweed",
        );
        assert!(!changed);
        assert_eq!(
            flags,
            vec![build_flag(false, Some("openSUSE_Tumbleweed"), None)]
        );
        // A global disable already covers the repository.
        let (flags, changed) =
            disable_build_flag_for(&[build_flag(false, None, None)], "openSUSE_Tumbleweed");
        assert!(!changed);
        assert_eq!(flags, vec![build_flag(false, None, None)]);
        // A global disable plus an enable for the repository: the
        // enable is removed and the global disable covers it.
        let (flags, changed) = disable_build_flag_for(
            &[
                build_flag(false, None, None),
                build_flag(true, Some("openSUSE_Tumbleweed"), None),
            ],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert_eq!(flags, vec![build_flag(false, None, None)]);
        // A repository-wide disable plus a global disable and a
        // repository-less arch-scoped enable: the repository-wide
        // disable already covers the repository, so the enable
        // does not force a new flag.
        let (flags, changed) = disable_build_flag_for(
            &[
                build_flag(false, Some("openSUSE_Tumbleweed"), None),
                build_flag(false, None, None),
                build_flag(true, None, Some("x86_64")),
            ],
            "openSUSE_Tumbleweed",
        );
        assert!(!changed);
        assert_eq!(
            flags,
            vec![
                build_flag(false, Some("openSUSE_Tumbleweed"), None),
                build_flag(false, None, None),
                build_flag(true, None, Some("x86_64")),
            ]
        );
    }

    #[test]
    fn disable_build_flag_for_is_a_no_op_when_the_arch_enable_is_itself_beaten() {
        // A repository-less arch-scoped enable that loses to an
        // arch disable on the same architecture does not beat the
        // global disable: the repository is already disabled
        // everywhere, so no repository-wide disable is added.
        let flags = vec![
            build_flag(false, None, None),
            build_flag(true, None, Some("x86_64")),
            build_flag(false, None, Some("x86_64")),
        ];
        let (out, changed) = disable_build_flag_for(&flags, "openSUSE_Tumbleweed");
        assert!(!changed);
        assert_eq!(out, flags);
        // The same holds when the enable loses to a repository-
        // scoped arch disable for the repository itself.
        let flags = vec![
            build_flag(false, None, None),
            build_flag(true, None, Some("x86_64")),
            build_flag(false, Some("openSUSE_Tumbleweed"), Some("x86_64")),
        ];
        let (out, changed) = disable_build_flag_for(&flags, "openSUSE_Tumbleweed");
        assert!(!changed);
        assert_eq!(out, flags);
    }

    #[test]
    fn disable_build_flag_for_covers_every_architecture() {
        // An arch-scoped disable alone leaves the repository enabled
        // elsewhere, so the repository-wide disable is still added.
        let (flags, changed) = disable_build_flag_for(
            &[build_flag(
                false,
                Some("openSUSE_Tumbleweed"),
                Some("aarch64"),
            )],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert_eq!(
            flags,
            vec![
                build_flag(false, Some("openSUSE_Tumbleweed"), Some("aarch64")),
                build_flag(false, Some("openSUSE_Tumbleweed"), None),
            ]
        );
        // An arch-scoped enable for the repository is removed: under
        // the backend's scoring it would otherwise keep the
        // repository enabled on that architecture.
        let (flags, changed) = disable_build_flag_for(
            &[build_flag(
                true,
                Some("openSUSE_Tumbleweed"),
                Some("x86_64"),
            )],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert_eq!(
            flags,
            vec![build_flag(false, Some("openSUSE_Tumbleweed"), None)]
        );
    }

    #[test]
    fn enable_build_flag_for_removes_the_flag_and_carves_out_a_global_disable() {
        let (flags, changed) = enable_build_flag_for(
            &[build_flag(false, Some("openSUSE_Tumbleweed"), None)],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert!(flags.is_empty());
        let (flags, changed) = enable_build_flag_for(&[], "openSUSE_Tumbleweed");
        assert!(!changed);
        assert!(flags.is_empty());
        // A global disable still covers the repository, so enabling
        // it needs an explicit repository-scoped enable.
        let (flags, changed) =
            enable_build_flag_for(&[build_flag(false, None, None)], "openSUSE_Tumbleweed");
        assert!(changed);
        assert_eq!(
            flags,
            vec![
                build_flag(false, None, None),
                build_flag(true, Some("openSUSE_Tumbleweed"), None),
            ]
        );
        // A global disable plus the repository's own disable: the
        // disable is removed and the enable is added.
        let (flags, changed) = enable_build_flag_for(
            &[
                build_flag(false, None, None),
                build_flag(false, Some("openSUSE_Tumbleweed"), None),
            ],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert_eq!(
            flags,
            vec![
                build_flag(false, None, None),
                build_flag(true, Some("openSUSE_Tumbleweed"), None),
            ]
        );
    }

    #[test]
    fn enable_build_flag_for_removes_arch_scoped_disables() {
        let (flags, changed) = enable_build_flag_for(
            &[build_flag(
                false,
                Some("openSUSE_Tumbleweed"),
                Some("aarch64"),
            )],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert!(flags.is_empty());
    }

    #[test]
    fn enable_build_flag_for_ignores_an_arch_scoped_global_disable() {
        // An arch-scoped repository-less disable disables every
        // repository on that architecture, not this one: enabling
        // the repository adds no carve-out for it, and the
        // disable-then-enable round trip returns to the flags as
        // they were.
        let start = vec![build_flag(false, None, Some("aarch64"))];
        let (flags, changed) = enable_build_flag_for(&start, "openSUSE_Tumbleweed");
        assert!(!changed);
        assert_eq!(flags, start);
        let (flags, changed) = disable_build_flag_for(&start, "openSUSE_Tumbleweed");
        assert!(changed);
        let (flags, changed) = enable_build_flag_for(&flags, "openSUSE_Tumbleweed");
        assert!(changed);
        assert_eq!(flags, start);
    }

    #[test]
    fn disable_build_flag_for_adds_the_flag_despite_an_arch_scoped_global_enable() {
        // A global disable plus a repository-less arch-scoped
        // enable: the enable outscores the global disable on that
        // architecture, so the repository-wide disable is added —
        // reporting no change would leave the repository enabled
        // there.
        let (flags, changed) = disable_build_flag_for(
            &[
                build_flag(false, None, None),
                build_flag(true, None, Some("x86_64")),
            ],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert_eq!(
            flags,
            vec![
                build_flag(false, None, None),
                build_flag(true, None, Some("x86_64")),
                build_flag(false, Some("openSUSE_Tumbleweed"), None),
            ]
        );
        // A repository-scoped arch disable for a *different*
        // repository does not suppress the enable: it disables
        // that other repository on the architecture, not this one,
        // so the repository-wide disable is still added.
        let (flags, changed) = disable_build_flag_for(
            &[
                build_flag(false, None, None),
                build_flag(true, None, Some("x86_64")),
                build_flag(false, Some("other-repo"), Some("x86_64")),
            ],
            "openSUSE_Tumbleweed",
        );
        assert!(changed);
        assert_eq!(
            flags,
            vec![
                build_flag(false, None, None),
                build_flag(true, None, Some("x86_64")),
                build_flag(false, Some("other-repo"), Some("x86_64")),
                build_flag(false, Some("openSUSE_Tumbleweed"), None),
            ]
        );
    }

    #[test]
    fn set_package_meta_devel_keeping_the_package_name_omits_the_package_attribute() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.devel = Some(("devel:other".to_string(), "foo".to_string()));
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("<devel project=\"devel:other\"/>"));
        assert!(!puts[0].1.contains("package=\"foo\""));
    }

    #[test]
    fn set_package_meta_put_body_round_trips_as_a_no_op_write() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let mut meta = parse_package_meta(PACKAGE_META).unwrap();
        meta.devel = Some(("devel:other".to_string(), "foo".to_string()));
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("<devel project=\"devel:other\"/>"));
        // The written document, read back, is the meta already
        // there: the same write is a no-op.
        let written = puts[0].1.clone();
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            &written,
        );
        let client = project_client(&http);
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_package_meta_unchanged_writes_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let client = project_client(&http);
        let meta = parse_package_meta(PACKAGE_META).unwrap();
        assert!(
            client
                .set_package_meta(
                    "home:scarabeus_iv",
                    "foo",
                    &meta,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    const SPEC: &str = "Name:           foo\nVersion:        1.0\nSummary:        A foo package\nLicense:        MIT\nUrl:            https://example.com/foo\n\n%description\nFoo does foo things.\n\nIt does them well.\n\n%package -n foo-devel\nSummary:        Development files for foo\n\n%description -n foo-devel\nDevelopment headers.\n\n%prep\n%autosetup\n";

    const DIRECTORY_ONE_SPEC: &str = "<directory name=\"foo\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"567\" mtime=\"1700000001\"/></directory>";

    fn update_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    fn update_stubs(http: FakeHttp, spec: &str) -> FakeHttp {
        http.with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            DIRECTORY_ONE_SPEC,
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
            spec,
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        )
        .with_put(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            "<status code=\"ok\" />",
        )
    }

    #[test]
    fn parse_spec_meta_reads_the_first_summary_url_and_bare_description() {
        let parsed = parse_spec_meta(SPEC);
        assert_eq!(parsed.title.as_deref(), Some("A foo package"));
        assert_eq!(parsed.url.as_deref(), Some("https://example.com/foo"));
        assert_eq!(
            parsed.description.as_deref(),
            Some("Foo does foo things.\n\nIt does them well.")
        );
    }

    #[test]
    fn parse_spec_meta_absent_or_empty_values_clear_the_field() {
        let parsed = parse_spec_meta("Name: foo\nVersion: 1.0\n");
        assert_eq!(parsed.title, None);
        assert_eq!(parsed.url, None);
        assert_eq!(parsed.description, None);
        let parsed = parse_spec_meta("Summary:\nUrl:  \n%description\n");
        assert_eq!(parsed.title, None);
        assert_eq!(parsed.url, None);
        assert_eq!(parsed.description, None);
    }

    #[test]
    fn parse_spec_meta_comment_only_values_name_nothing() {
        let parsed = parse_spec_meta("Summary: # real\nUrl: # https://example.com\n");
        assert_eq!(parsed.title, None);
        assert_eq!(parsed.url, None);
        // A comment-only first tag blocks nothing, like an
        // empty one; a `#` inside the value is value text.
        let parsed =
            parse_spec_meta("Summary: # real\nSummary: C# tools\nUrl: https://example.com/#frag\n");
        assert_eq!(parsed.title.as_deref(), Some("C# tools"));
        assert_eq!(parsed.url.as_deref(), Some("https://example.com/#frag"));
    }

    #[test]
    fn parse_spec_meta_tags_are_case_insensitive_and_allow_space_before_the_colon() {
        let parsed = parse_spec_meta("summary:   lower case\nURL : https://example.com/x\n");
        assert_eq!(parsed.title.as_deref(), Some("lower case"));
        assert_eq!(parsed.url.as_deref(), Some("https://example.com/x"));
    }

    #[test]
    fn parse_spec_meta_tags_stop_at_the_changelog() {
        // The `%changelog` stop is the discipline the tag scan
        // shares with `parse_spec`: a tag inside changelog prose
        // is not a tag.
        let parsed = parse_spec_meta(
            "Name: foo\nSummary: A foo package\nUrl: https://example.com/foo\n%changelog\n- Update to 2.0\n- Summary: evil\n",
        );
        assert_eq!(parsed.title.as_deref(), Some("A foo package"));
        assert_eq!(parsed.url.as_deref(), Some("https://example.com/foo"));
    }

    #[test]
    fn parse_spec_meta_tags_in_prose_or_comments_do_not_count() {
        let parsed = parse_spec_meta(
            "# Summary: commented\n%description\nSummary: prose\nUrl: https://example.com/prose\n",
        );
        assert_eq!(parsed.title, None);
        assert_eq!(parsed.url, None);
        let parsed = parse_spec_meta("  Summary: indented\n  Url: https://example.com/foo\n");
        assert_eq!(parsed.title.as_deref(), Some("indented"));
        assert_eq!(parsed.url.as_deref(), Some("https://example.com/foo"));
        // An empty first tag blocks nothing.
        let parsed =
            parse_spec_meta("Summary:\nSummary: real\nUrl:\nUrl: https://example.com/foo\n");
        assert_eq!(parsed.title.as_deref(), Some("real"));
        assert_eq!(parsed.url.as_deref(), Some("https://example.com/foo"));
    }

    #[test]
    fn parse_spec_meta_stops_at_inexact_context() {
        // Repeated reactive quotes exhaust the quote
        // budget and the macro body boundary reads under
        // the fallback: meta after it is not read exact.
        let repeated = "'{'".repeat(100);
        let spec = format!(
            "Summary: A foo package\n%{{expand:{repeated}'}} ; echo '\n}}\nUrl: https://example.com/evil\n"
        );
        let parsed = parse_spec_meta(&spec);
        assert_eq!(parsed.title.as_deref(), Some("A foo package"));
        assert_eq!(parsed.url, None);
    }

    #[test]
    fn parse_spec_meta_a_named_description_section_does_not_start_the_section() {
        let parsed =
            parse_spec_meta("%description -n foo\nNamed only.\n%description\nBare one.\n%prep\n");
        assert_eq!(parsed.description.as_deref(), Some("Bare one."));
    }

    #[test]
    fn parse_spec_meta_description_and_tags_read_the_document_model() {
        // Indented bare %description starts the section, an
        // indented section ends it, and a macro-expansion
        // prose line is description text.
        let parsed = parse_spec_meta(
            "Summary: A foo package\n  %DESCRIPTION\n%{name} does foo things.\nMore.\n  %package sub\nSummary: sub\n",
        );
        assert_eq!(
            parsed.description.as_deref(),
            Some("%{name} does foo things.\nMore.")
        );
        // A %description / Summary spelled inside a macro
        // body or changelog prose is not the meta.
        let parsed = parse_spec_meta(
            "%define body %{expand:\nSummary: evil\n%description\nEvil.\n}\nSummary: real\n%description\nReal.\n%changelog\n%description\nChangelog prose.\n",
        );
        assert_eq!(parsed.title.as_deref(), Some("real"));
        assert_eq!(parsed.description.as_deref(), Some("Real."));
        // A multiline macro expansion inside the description
        // is description text, body lines included.
        let parsed = parse_spec_meta("%description\n%{expand:\nGenerated text.\n}\nMore.\n%prep\n");
        assert_eq!(
            parsed.description.as_deref(),
            Some("%{expand:\nGenerated text.\n}\nMore.")
        );
    }

    #[test]
    fn update_package_meta_from_spec_discovers_the_spec_and_puts_the_spec_fields() {
        let http = update_stubs(FakeHttp::new(), SPEC);
        let client = update_client(&http);
        assert!(
            client
                .update_package_meta_from_spec(
                    "home:scarabeus_iv",
                    "foo",
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<title>A foo package</title>"));
        assert!(rendered.contains("<url>https://example.com/foo</url>"));
        assert!(
            rendered
                .contains("<description>Foo does foo things.\n\nIt does them well.</description>")
        );
        assert!(rendered.contains("<releasename>foo</releasename>"));
        assert!(rendered.contains("<devel project=\"devel:languages:python\"/>"));
        assert!(rendered.contains("<person userid=\"alice\" role=\"maintainer\"/>"));
        assert!(rendered.contains("<lock><enable/></lock>"));
        assert!(rendered.contains("<scmsync>https://github.com/openSUSE/foo.git</scmsync>"));
    }

    #[test]
    fn update_package_meta_from_spec_discovers_an_uppercase_spec() {
        // Spec discovery is case-insensitive, like the validators:
        // a `FOO.SPEC`-only package resolves instead of erroring
        // "no spec file".
        const DIRECTORY_ONE_UPPER_SPEC: &str = "<directory name=\"foo\"><entry name=\"FOO.SPEC\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/><entry name=\"FOO.CHANGES\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"567\" mtime=\"1700000001\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                DIRECTORY_ONE_UPPER_SPEC,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/FOO.SPEC",
                SPEC,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = update_client(&http);
        assert!(
            client
                .update_package_meta_from_spec(
                    "home:scarabeus_iv",
                    "foo",
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn update_package_meta_from_spec_with_a_named_spec_skips_the_listing() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/other.spec",
                SPEC,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = update_client(&http);
        assert!(
            client
                .update_package_meta_from_spec(
                    "home:scarabeus_iv",
                    "foo",
                    Some("other.spec"),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn update_package_meta_from_spec_unchanged_writes_nothing() {
        let spec =
            "Summary: Old title\nUrl: https://example.com/old\n%description\nOld description\n";
        let http = update_stubs(FakeHttp::new(), spec);
        let client = update_client(&http);
        assert!(
            client
                .update_package_meta_from_spec(
                    "home:scarabeus_iv",
                    "foo",
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn update_package_meta_from_spec_refuses_zero_or_many_specs() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            "<directory name=\"foo\"><entry name=\"foo.changes\"/></directory>",
        );
        let client = update_client(&http);
        let err = client
            .update_package_meta_from_spec(
                "home:scarabeus_iv",
                "foo",
                None,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            "<directory name=\"foo\"><entry name=\"foo.spec\"/><entry name=\"bar.spec\"/></directory>",
        );
        let client = update_client(&http);
        let err = client
            .update_package_meta_from_spec(
                "home:scarabeus_iv",
                "foo",
                None,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn update_package_meta_from_spec_dry_run_records_the_update_and_sends_nothing() {
        let http = update_stubs(FakeHttp::new(), SPEC);
        let client = update_client(&http);
        let dry = DryRun::new(true);
        assert!(
            client
                .update_package_meta_from_spec(
                    "home:scarabeus_iv",
                    "foo",
                    None,
                    &dry,
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: update package meta of home:scarabeus_iv/foo from spec (foo.spec)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn update_package_meta_from_spec_requires_credentials() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        use crate::auth::Credentials;
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    /// Helper run only as a subprocess by
    /// `update_package_meta_from_spec_refuses_a_devel_project_target_when_the_guard_is_on`:
    /// the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn update_package_meta_from_spec_refuses_a_devel_project_target_when_the_guard_is_on_subprocess_helper()
     {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"foo\"/></package>",
        );
        let client = update_client(&http);
        let err = client
            .update_package_meta_from_spec(
                "devel:tools",
                "foo",
                None,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        // The guard's Factory lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn update_package_meta_from_spec_refuses_a_devel_project_target_when_the_guard_is_on() {
        run_test_in_subprocess(
            "obs::meta::tests::update_package_meta_from_spec_refuses_a_devel_project_target_when_the_guard_is_on_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `update_package_meta_from_spec_force_bypasses_the_devel_project_guard`:
    /// the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn update_package_meta_from_spec_force_bypasses_the_devel_project_guard_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo",
                DIRECTORY_ONE_SPEC,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo/foo.spec",
                SPEC,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo/_meta",
                "<package name=\"foo\" project=\"devel:tools\"><title>Old title</title><description>Old description</description><url>https://example.com/old</url></package>",
            )
            .with_put(
                "https://api.opensuse.org/source/devel:tools/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = update_client(&http);
        assert!(
            client
                .update_package_meta_from_spec(
                    "devel:tools",
                    "foo",
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Bypass
                )
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
    }
    #[test]
    fn update_package_meta_from_spec_force_bypasses_the_devel_project_guard() {
        run_test_in_subprocess(
            "obs::meta::tests::update_package_meta_from_spec_force_bypasses_the_devel_project_guard_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn role_add_project_adds_a_group_role_and_keeps_the_person() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .role_add_project(
                    "home:scarabeus_iv",
                    &RoleGrant::group("editors", "reviewer"),
                    &[],
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(http.get_calls().len(), 2);
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"alice\" role=\"maintainer\"/>")
        );
        assert!(
            puts[0]
                .1
                .contains("<group groupid=\"editors\" role=\"reviewer\"/>")
        );
        assert!(puts[0].1.contains("<title>Old title</title>"));
        assert!(puts[0].1.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn role_add_project_granting_a_role_already_held_writes_nothing() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            !client
                .role_add_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("alice", "maintainer"),
                    &[],
                    &DryRun::new(false)
                )
                .unwrap()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_add_project_rejects_a_role_outside_the_local_roles() {
        let http = FakeHttp::new();
        let client = project_client(&http);
        let err = client
            .role_add_project(
                "home:scarabeus_iv",
                &RoleGrant::person("alice", "admin"),
                &[],
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("roles are maintainer, bugowner, reviewer, downloader, reader"),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn role_add_project_rejects_an_invalid_role_before_the_missing_grantee() {
        let http = FakeHttp::new();
        let client = project_client(&http);
        let err = client
            .role_add_project(
                "home:scarabeus_iv",
                &RoleGrant {
                    person: None,
                    group: None,
                    role: "admin".to_string(),
                },
                &[],
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("invalid OBS role"), "{}", err.context);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn role_add_project_rejects_a_grant_with_no_grantee() {
        let http = FakeHttp::new();
        let client = project_client(&http);
        let err = client
            .role_add_project(
                "home:scarabeus_iv",
                &RoleGrant {
                    person: None,
                    group: None,
                    role: "maintainer".to_string(),
                },
                &[],
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("no person or group"),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn role_add_project_dry_run_records_the_grant_and_sends_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let dry = DryRun::new(true);
        assert!(
            client
                .role_add_project(
                    "home:scarabeus_iv",
                    &RoleGrant::group("editors", "reviewer"),
                    &[],
                    &dry
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: add reviewer role for group editors on project home:scarabeus_iv"
                    .to_string()
            ]
        );
    }

    #[test]
    fn role_add_project_dry_run_skips_a_grant_already_held() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let dry = DryRun::new(true);
        assert!(
            client
                .role_add_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("alice", "maintainer"),
                    &[],
                    &dry
                )
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would skip: maintainer role for person alice already present on project home:scarabeus_iv"
                    .to_string()
            ]
        );
    }

    #[test]
    fn role_add_package_live_skips_a_grant_already_held() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let client = project_client(&http);
        assert!(
            !client
                .role_add_package(
                    "home:scarabeus_iv",
                    "foo",
                    &RoleGrant::person("alice", "maintainer"),
                    &[],
                    &DryRun::new(false),
                )
                .unwrap()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_add_project_grant_restoring_a_removed_role_plans_a_write() {
        // The grant restores a role the caller removed: the skip
        // decision reads the post-removal state, so the dry-run plan
        // records a would-do instead of a skip against the stale read.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let client = project_client(&http);
        let dry = DryRun::new(true);
        assert!(
            client
                .role_add_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("alice", "maintainer"),
                    &[("alice".to_string(), vec!["maintainer".to_string()])],
                    &dry
                )
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: add maintainer role for person alice on project home:scarabeus_iv"
                    .to_string()
            ]
        );
    }

    #[test]
    fn role_add_package_adds_a_person_and_a_group_role() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .role_add_package(
                    "home:scarabeus_iv",
                    "foo",
                    &RoleGrant::new(Some("bob"), Some("editors"), "reviewer"),
                    &[],
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(http.get_calls().len(), 2);
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"alice\" role=\"maintainer\"/>")
        );
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"bob\" role=\"reviewer\"/>")
        );
        assert!(
            puts[0]
                .1
                .contains("<group groupid=\"editors\" role=\"reviewer\"/>")
        );
        assert!(puts[0].1.contains("<title>Old title</title>"));
        assert!(puts[0].1.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn role_remove_project_removes_the_role_and_keeps_the_rest() {
        const TWO_MAINTAINERS: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"maintainer\"/><group groupid=\"editors\" role=\"bugowner\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                TWO_MAINTAINERS,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .role_remove_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("bob", "maintainer"),
                    true,
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(http.get_calls().len(), 2);
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"alice\" role=\"maintainer\"/>")
        );
        assert!(!puts[0].1.contains("bob"));
        assert!(
            puts[0]
                .1
                .contains("<group groupid=\"editors\" role=\"bugowner\"/>")
        );
        assert!(puts[0].1.contains("<title>Old title</title>"));
    }

    #[test]
    fn role_remove_project_removes_a_server_held_role_outside_the_local_set() {
        // The server may hold a role the local set never grants
        // (an `admin` left by an older server, for example): the
        // removal matches what the meta holds, it never writes a
        // new role, so the up-front validation must not refuse it.
        const WITH_ADMIN: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"admin\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                WITH_ADMIN,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .role_remove_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("bob", "admin"),
                    true,
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(!puts[0].1.contains("bob"));
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"alice\" role=\"maintainer\"/>")
        );
    }

    #[test]
    fn role_remove_project_refuses_without_force() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"maintainer\"/></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            META,
        );
        let client = project_client(&http);
        let err = client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::person("alice", "maintainer"),
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("without force"), "{}", err.context);
        // The live-only force guard refuses before any read.
        assert_eq!(http.get_calls().len(), 0);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_remove_project_live_without_force_reports_the_force_refusal() {
        // The live-only force guard runs before any server read: a
        // no-force live call reports the confirmation refusal, not
        // a credential error, and pays for no reads.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::person("alice", "maintainer"),
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("without force"), "{}", err.context);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn role_remove_project_dry_run_without_force_plans() {
        const META: &str = "<project name=\"home:scarabeus_iv\"><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"maintainer\"/></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            META,
        );
        let client = project_client(&http);
        let dry = DryRun::new(true);
        client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::person("alice", "maintainer"),
                false,
                &dry,
            )
            .unwrap();
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: remove maintainer role for person alice from project home:scarabeus_iv (unverified: live refuses this removal without force)"
                .to_string()]
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn role_remove_project_dry_run_with_force_omits_the_qualifier() {
        // With force the live call would not refuse, so the plan
        // names no refusal: the qualifier reads only when force is
        // off.
        const META: &str = "<project name=\"home:scarabeus_iv\"><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"maintainer\"/></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            META,
        );
        let client = project_client(&http);
        let dry = DryRun::new(true);
        client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::person("alice", "maintainer"),
                true,
                &dry,
            )
            .unwrap();
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: remove maintainer role for person alice from project home:scarabeus_iv"
                .to_string()]
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn role_remove_project_refuses_a_pair_that_is_not_present() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let err = client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::person("carol", "reviewer"),
                true,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(
            err.context
                .contains("not found on project home:scarabeus_iv"),
            "{}",
            err.context
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_remove_project_refuses_removing_the_last_maintainer() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let err = client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::person("alice", "maintainer"),
                true,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("last maintainer"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_remove_package_allows_removing_the_last_package_maintainer() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .role_remove_package(
                    "home:scarabeus_iv",
                    "foo",
                    &RoleGrant::person("alice", "maintainer"),
                    true,
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(http.get_calls().len(), 2);
        assert!(!puts[0].1.contains("alice"));
        assert!(puts[0].1.contains("<title>Old title</title>"));
        assert!(puts[0].1.contains("<lock><enable/></lock>"));
    }

    #[test]
    fn role_remove_package_removes_a_server_held_role_outside_the_local_set() {
        // Like the project path: the server may hold a role the
        // local set never grants (an `admin` left by an older
        // server, for example): the removal matches what the meta
        // holds, it never writes a new role, so the up-front
        // validation must not refuse it.
        const WITH_ADMIN: &str = "<package name=\"foo\" project=\"home:scarabeus_iv\"><title>Old title</title><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"admin\"/><lock><enable/></lock></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                WITH_ADMIN,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .role_remove_package(
                    "home:scarabeus_iv",
                    "foo",
                    &RoleGrant::person("bob", "admin"),
                    true,
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(!puts[0].1.contains("bob"));
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"alice\" role=\"maintainer\"/>")
        );
    }

    #[test]
    fn role_remove_package_dry_run_records_the_removal_and_sends_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let client = project_client(&http);
        let dry = DryRun::new(true);
        assert!(
            client
                .role_remove_package(
                    "home:scarabeus_iv",
                    "foo",
                    &RoleGrant::person("alice", "maintainer"),
                    true,
                    &dry
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: remove maintainer role for person alice from package home:scarabeus_iv/foo"
                .to_string()]
        );
    }

    #[test]
    fn role_remove_package_dry_run_without_force_plans() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let client = project_client(&http);
        let dry = DryRun::new(true);
        client
            .role_remove_package(
                "home:scarabeus_iv",
                "foo",
                &RoleGrant::person("alice", "maintainer"),
                false,
                &dry,
            )
            .unwrap();
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: remove maintainer role for person alice from package home:scarabeus_iv/foo (unverified: live refuses this removal without force)"
                .to_string()]
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn role_remove_package_live_without_force_refuses_before_any_read() {
        // The live-only force guard refuses before the meta read:
        // a no-force live call pays for no GETs.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let client = project_client(&http);
        let err = client
            .role_remove_package(
                "home:scarabeus_iv",
                "foo",
                &RoleGrant::person("alice", "maintainer"),
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("without force"), "{}", err.context);
        assert_eq!(http.get_calls().len(), 0);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_remove_package_live_without_force_reports_the_force_refusal() {
        // The live-only force guard runs before any server read: a
        // no-force live call reports the confirmation refusal, not
        // a credential error.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .role_remove_package(
                "home:scarabeus_iv",
                "foo",
                &RoleGrant::person("alice", "maintainer"),
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("without force"), "{}", err.context);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn set_bugowner_project_replaces_person_and_group_bugowners_with_force() {
        let meta = "<project name=\"home:scarabeus_iv\"><title>T</title><person userid=\"alice\" role=\"maintainer\"/><person userid=\"carol\" role=\"bugowner\"/><group groupid=\"editors\" role=\"bugowner\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .set_bugowner_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("bob", "bugowner"),
                    true,
                    &DryRun::new(false),
                )
                .unwrap()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"bob\" role=\"bugowner\"/>"),
            "{}",
            puts[0].1
        );
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"alice\" role=\"maintainer\"/>"),
            "{}",
            puts[0].1
        );
        assert!(!puts[0].1.contains("carol"), "{}", puts[0].1);
        assert!(!puts[0].1.contains("editors"), "{}", puts[0].1);
    }

    #[test]
    fn set_bugowner_project_live_without_force_refuses_replacing_another() {
        let meta = "<project name=\"home:scarabeus_iv\"><title>T</title><person userid=\"alice\" role=\"maintainer\"/><person userid=\"carol\" role=\"bugowner\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let err = client
            .set_bugowner_project(
                "home:scarabeus_iv",
                &RoleGrant::person("bob", "bugowner"),
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("person carol"), "{}", err.context);
        assert!(http.put_calls().is_empty());
        // The dry-run plan names the same refusal and writes nothing.
        let dry_run = DryRun::new(true);
        client
            .set_bugowner_project(
                "home:scarabeus_iv",
                &RoleGrant::person("bob", "bugowner"),
                false,
                &dry_run,
            )
            .unwrap();
        assert!(http.put_calls().is_empty());
        assert!(
            dry_run.plan()[0].contains("live refuses replacing bugowner person carol"),
            "{}",
            dry_run.plan()[0]
        );
    }

    #[test]
    fn set_bugowner_package_without_an_existing_bugowner_needs_no_force() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .set_bugowner_package(
                    "home:scarabeus_iv",
                    "foo",
                    &RoleGrant::group("editors", "bugowner"),
                    false,
                    &DryRun::new(false),
                )
                .unwrap()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0]
                .1
                .contains("<group groupid=\"editors\" role=\"bugowner\"/>"),
            "{}",
            puts[0].1
        );
    }

    #[test]
    fn set_bugowner_already_set_writes_nothing_and_plans_a_skip() {
        let meta = "<project name=\"home:scarabeus_iv\"><title>T</title><person userid=\"bob\" role=\"bugowner\"/><person userid=\"alice\" role=\"maintainer\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            !client
                .set_bugowner_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("bob", "bugowner"),
                    false,
                    &DryRun::new(false),
                )
                .unwrap()
        );
        assert!(http.put_calls().is_empty());
        let dry_run = DryRun::new(true);
        assert!(
            !client
                .set_bugowner_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("bob", "bugowner"),
                    false,
                    &dry_run,
                )
                .unwrap()
        );
        assert!(
            dry_run.plan()[0].contains("would skip"),
            "{}",
            dry_run.plan()[0]
        );

        // The group list has the same no-op shape: the sole
        // bugowner group stands before a later unrelated group
        // role, so setting it again writes nothing.
        let meta = "<project name=\"home:scarabeus_iv\"><title>T</title><group groupid=\"editors\" role=\"bugowner\"/><group groupid=\"reviewers\" role=\"maintainer\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            !client
                .set_bugowner_project(
                    "home:scarabeus_iv",
                    &RoleGrant::group("editors", "bugowner"),
                    false,
                    &DryRun::new(false),
                )
                .unwrap()
        );
        assert!(http.put_calls().is_empty());
        let dry_run = DryRun::new(true);
        assert!(
            !client
                .set_bugowner_project(
                    "home:scarabeus_iv",
                    &RoleGrant::group("editors", "bugowner"),
                    false,
                    &dry_run,
                )
                .unwrap()
        );
        assert!(
            dry_run.plan()[0].contains("would skip"),
            "{}",
            dry_run.plan()[0]
        );
    }

    #[test]
    fn set_bugowner_refuses_a_wrong_role_and_two_grantees() {
        let http = FakeHttp::new();
        let client = project_client(&http);
        for grant in [
            RoleGrant::person("bob", "maintainer"),
            RoleGrant::new(Some("bob"), Some("editors"), "bugowner"),
            RoleGrant::new(None, None, "bugowner"),
        ] {
            let err = client
                .set_bugowner_project("home:scarabeus_iv", &grant, true, &DryRun::new(false))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{grant:?}");
        }
        assert!(http.get_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_add_project_requires_credentials() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        use crate::auth::Credentials;
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn role_add_package_requires_credentials() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        use crate::auth::Credentials;
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn role_remove_project_requires_credentials() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        use crate::auth::Credentials;
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn role_remove_package_requires_credentials() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        use crate::auth::Credentials;
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn role_remove_project_refuses_removing_the_last_group_maintainer() {
        const GROUP_MAINTAINER: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><group groupid=\"editors\" role=\"maintainer\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                GROUP_MAINTAINER,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let err = client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::group("editors", "maintainer"),
                true,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("last maintainer"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_remove_project_removing_a_non_maintainer_role_with_one_maintainer_succeeds() {
        const MAINTAINER_AND_BUGOWNER: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"bugowner\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                MAINTAINER_AND_BUGOWNER,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        assert!(
            client
                .role_remove_project(
                    "home:scarabeus_iv",
                    &RoleGrant::person("bob", "bugowner"),
                    true,
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0]
                .1
                .contains("<person userid=\"alice\" role=\"maintainer\"/>")
        );
        assert!(!puts[0].1.contains("bob"));
    }

    #[test]
    fn role_remove_project_refuses_removing_both_maintainers_in_one_call() {
        const PERSON_AND_GROUP_MAINTAINERS: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><person userid=\"alice\" role=\"maintainer\"/><group groupid=\"editors\" role=\"maintainer\"/></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PERSON_AND_GROUP_MAINTAINERS,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let err = client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::new(Some("alice"), Some("editors"), "maintainer"),
                true,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("last maintainer"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn role_remove_project_refuses_a_missing_pair_without_a_partial_write() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let client = project_client(&http);
        let err = client
            .role_remove_project(
                "home:scarabeus_iv",
                &RoleGrant::new(Some("alice"), Some("editors"), "maintainer"),
                true,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(err.context.contains("not found"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn validate_roles_accepts_server_logins_for_persons() {
        // Persons follow the shared login rule; groups keep the OBS
        // name shape.
        let persons = vec![
            NamedRole {
                name: "_alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "a+b".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "a b".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
        ];
        let groups = vec![NamedRole {
            name: "editors".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        assert!(validate_roles(&persons, &groups).is_ok());
        let short = vec![NamedRole {
            name: "a".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        assert!(validate_roles(&short, &[]).is_err());
        let slashed = vec![NamedRole {
            name: "a/b".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        assert!(validate_roles(&slashed, &[]).is_err());
        // The group half: groups keep the OBS name shape, so a
        // spaced group is refused and a 1-char group accepted.
        let spaced_group = vec![NamedRole {
            name: "a b".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        assert!(validate_roles(&[], &spaced_group).is_err());
        let short_group = vec![NamedRole {
            name: "a".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        assert!(validate_roles(&[], &short_group).is_ok());
    }

    #[test]
    fn grantee_phrase_accepts_a_server_login_person() {
        let phrase = grantee_phrase(&RoleGrant::new(Some("a b"), None, "maintainer")).unwrap();
        assert_eq!(phrase, "person a b");
        assert!(grantee_phrase(&RoleGrant::new(Some("a"), None, "maintainer")).is_err());
        // The group half keeps the OBS name shape.
        assert!(grantee_phrase(&RoleGrant::new(None, Some("a b"), "maintainer")).is_err());
        let phrase = grantee_phrase(&RoleGrant::new(None, Some("a"), "maintainer")).unwrap();
        assert_eq!(phrase, "group a");
    }

    #[test]
    fn validate_meta_file_grantees_accepts_a_server_login_person() {
        let text =
            "<project name=\"home:alice\"><person userid=\"a b\" role=\"maintainer\"/></project>";
        assert!(validate_meta_file_grantees(text).is_ok());
        let text =
            "<project name=\"home:alice\"><person userid=\"a\" role=\"maintainer\"/></project>";
        assert!(validate_meta_file_grantees(text).is_err());
        // The group half keeps the OBS name shape.
        let text =
            "<project name=\"home:alice\"><group groupid=\"a\" role=\"maintainer\"/></project>";
        assert!(validate_meta_file_grantees(text).is_ok());
        let text =
            "<project name=\"home:alice\"><group groupid=\"a b\" role=\"maintainer\"/></project>";
        assert!(validate_meta_file_grantees(text).is_err());
    }
}
