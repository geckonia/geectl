//! Attribute, pattern, user and group meta, and meta blame: the
//! meta surfaces beyond project/package meta.
//!
//! Attributes live on a project, a package, or a subpackage
//! (`/source/<project>[/<package>[/<subpackage>]]/_attribute`);
//! patterns are a project's pattern files
//! (`/source/<project>/_pattern/<name>`); user and group meta are
//! the person and group documents (`/person/<login>`,
//! `/group/<title>`). Blame is the server's per-line annotation
//! (`view=blame`) of a project meta, package meta, prjconf, or
//! attribute document.
//!
//! Writes are dry-run by default, like every mutation: the plan
//! is recorded and nothing is sent. User and group edits read the
//! current document first, in both modes, and write the edited
//! document back whole, preserving elements the typed fields do
//! not name; a write that would change nothing is a skip.

use super::DryRun;
use super::ObsClient;
use super::common::{elements, meta_envelope, parse_status_ok, single_element_text, tag_attr};
use crate::debug::strip_terminal_controls;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::{valid_obs_login, valid_obs_name};
use crate::plan::truncate_plan_text;
use crate::url::build_url;
use crate::xml::{XmlDoc, xml_escape, xml_unescape};

const CREDENTIALS_HINT: &str =
    "(GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])";

/// One OBS attribute: its namespace, name, and values in server
/// order. An attribute with no values reads with an empty list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObsAttribute {
    /// The attribute namespace (`OBS` for the built-in set).
    pub namespace: String,
    /// The attribute name within the namespace.
    pub name: String,
    /// The attribute values, in server order.
    pub values: Vec<String>,
}

impl ObsAttribute {
    /// The `NAMESPACE:NAME` spelling.
    pub fn qualified_name(&self) -> String {
        format!("{}:{}", self.namespace, self.name)
    }
}

/// Where an attribute lives: a project, a package in it, or a
/// subpackage of the package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeTarget {
    /// The project holding the attribute.
    pub project: String,
    /// The package holding it, when it is a package attribute.
    pub package: Option<String>,
    /// The subpackage holding it; needs `package`.
    pub subpackage: Option<String>,
}

impl AttributeTarget {
    /// A validated attribute target: every name an OBS name, and a
    /// subpackage only with its package.
    pub fn new(
        project: &str,
        package: Option<&str>,
        subpackage: Option<&str>,
    ) -> Result<Self, GeectlError> {
        validate_name("project", project)?;
        if let Some(package) = package {
            validate_name("package", package)?;
        }
        if let Some(subpackage) = subpackage {
            if package.is_none() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a subpackage attribute needs its package",
                ));
            }
            validate_name("subpackage", subpackage)?;
        }
        Ok(AttributeTarget {
            project: project.to_string(),
            package: package.map(str::to_string),
            subpackage: subpackage.map(str::to_string),
        })
    }

    /// The target as a phrase for plans and results.
    pub fn describe(&self) -> String {
        match (&self.package, &self.subpackage) {
            (Some(package), Some(subpackage)) => {
                format!("{}/{package}/{subpackage}", self.project)
            }
            (Some(package), None) => format!("{}/{package}", self.project),
            _ => self.project.clone(),
        }
    }

    fn segments(&self) -> Vec<&str> {
        let mut segments = vec!["source", self.project.as_str()];
        if let Some(package) = &self.package {
            segments.push(package);
        }
        if let Some(subpackage) = &self.subpackage {
            segments.push(subpackage);
        }
        segments.push("_attribute");
        segments
    }
}

/// Validate an attribute name in `NAMESPACE:NAME` form, returning
/// the two parts. Both parts are OBS names without a colon of
/// their own.
pub fn validate_attribute_name(attribute: &str) -> Result<(&str, &str), GeectlError> {
    let invalid = || {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS attribute name: {attribute:?}; use NAMESPACE:NAME"),
        )
    };
    let (namespace, name) = attribute.split_once(':').ok_or_else(invalid)?;
    if name.contains(':') || !valid_attribute_part(namespace) || !valid_attribute_part(name) {
        return Err(invalid());
    }
    Ok((namespace, name))
}

fn valid_attribute_part(part: &str) -> bool {
    !part.is_empty()
        && part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn validate_name(label: &str, value: &str) -> Result<(), GeectlError> {
    if valid_obs_name(value) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS {label} name: {value:?}"),
        ))
    }
}

fn validate_email(email: &str) -> Result<(), GeectlError> {
    let valid = email.len() >= 3
        && email.matches('@').count() == 1
        && !email.starts_with('@')
        && !email.ends_with('@')
        && email.chars().all(|c| !c.is_whitespace() && !c.is_control());
    if valid {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid email address: {email:?}"),
        ))
    }
}

/// Parse an `<attributes>` document. A document the parser does
/// not recognise in full is `None`, never a partial list.
pub fn parse_attributes(body: &str) -> Option<Vec<ObsAttribute>> {
    let (_, inner) = meta_envelope(body, "attributes").ok()?;
    let mut attributes = Vec::new();
    for (element, attribute_inner) in elements(inner, "attribute").ok()? {
        let namespace = tag_attr(&element, "namespace")?;
        let name = tag_attr(&element, "name")?;
        let mut values = Vec::new();
        for (_, value_inner) in elements(&attribute_inner, "value").ok()? {
            values.push(xml_unescape(value_inner.trim()));
        }
        attributes.push(ObsAttribute {
            namespace: xml_unescape(&namespace),
            name: xml_unescape(&name),
            values,
        });
    }
    Some(attributes)
}

/// One pattern file in a project's pattern list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternEntry {
    /// The pattern file name.
    pub name: String,
    /// The file's md5, when the listing carries one.
    pub md5: Option<String>,
    /// The file's size in bytes, when the listing carries one.
    pub size: Option<u64>,
}

/// Parse a pattern listing (`<directory>` of `<entry>` items). A
/// document the parser does not recognise is `None`.
pub fn parse_pattern_list(body: &str) -> Option<Vec<PatternEntry>> {
    let (_, inner) = meta_envelope(body, "directory").ok()?;
    let mut entries = Vec::new();
    for (element, _) in elements(inner, "entry").ok()? {
        let name = tag_attr(&element, "name")?;
        entries.push(PatternEntry {
            name: xml_unescape(&name),
            md5: tag_attr(&element, "md5").map(|value| xml_unescape(&value)),
            size: tag_attr(&element, "size").and_then(|value| value.parse().ok()),
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Some(entries)
}

/// A user document: the typed fields of `/person/<login>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserMeta {
    /// The login.
    pub login: String,
    /// The email address, when the document carries one.
    pub email: Option<String>,
    /// The real name, when the document carries one.
    pub realname: Option<String>,
    /// The account state (`confirmed`, `locked`, ...).
    pub state: String,
    /// The global roles, in server order.
    pub global_roles: Vec<String>,
    /// The watched projects, in server order.
    pub watchlist_projects: Vec<String>,
}

/// The field changes a user-meta edit makes. `None` keeps the
/// current value; the clear flags remove a field; a watchlist
/// replaces the watched projects whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserMetaFields {
    /// Set the real name.
    pub realname: Option<String>,
    /// Clear the real name.
    pub clear_realname: bool,
    /// Set the email address.
    pub email: Option<String>,
    /// Clear the email address.
    pub clear_email: bool,
    /// Replace the watched projects with these.
    pub watchlist_projects: Option<Vec<String>>,
}

impl UserMetaFields {
    fn validate(&self) -> Result<(), GeectlError> {
        if self.realname.is_some() && self.clear_realname {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--realname and --clear-realname conflict",
            ));
        }
        if self.email.is_some() && self.clear_email {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--email and --clear-email conflict",
            ));
        }
        if let Some(email) = &self.email {
            validate_email(email)?;
        }
        if let Some(projects) = &self.watchlist_projects {
            for project in projects {
                validate_name("project", project)?;
            }
        }
        if self.realname.is_none()
            && !self.clear_realname
            && self.email.is_none()
            && !self.clear_email
            && self.watchlist_projects.is_none()
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a user-meta edit names no field to change",
            ));
        }
        Ok(())
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(realname) = &self.realname {
            parts.push(format!("realname {}", truncate_plan_text(realname)));
        }
        if self.clear_realname {
            parts.push("clear realname".to_string());
        }
        if let Some(email) = &self.email {
            parts.push(format!("email {email}"));
        }
        if self.clear_email {
            parts.push("clear email".to_string());
        }
        if let Some(projects) = &self.watchlist_projects {
            parts.push(format!("watchlist {}", projects.join(", ")));
        }
        parts.join(", ")
    }
}

/// Parse a `<person>` document into its typed fields. A document
/// missing its login or state is `None`.
pub fn parse_user_meta(body: &str) -> Option<UserMeta> {
    let (_, inner) = meta_envelope(body, "person").ok()?;
    let token = |tag: &str| -> Option<String> {
        single_element_text(inner, tag, "person", "OBS person response")
            .ok()
            .flatten()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let mut global_roles = Vec::new();
    for (_, role_inner) in elements(inner, "globalrole").ok()? {
        let role = xml_unescape(role_inner.trim());
        if !role.is_empty() {
            global_roles.push(role);
        }
    }
    let mut watchlist_projects = Vec::new();
    for (_, watchlist_inner) in elements(inner, "watchlist").ok()? {
        for (element, _) in elements(&watchlist_inner, "project").ok()? {
            if let Some(name) = tag_attr(&element, "name") {
                watchlist_projects.push(xml_unescape(&name));
            }
        }
    }
    Some(UserMeta {
        login: token("login")?,
        email: token("email").map(|value| strip_terminal_controls(&value)),
        realname: token("realname").map(|value| strip_terminal_controls(&value)),
        state: token("state")?,
        global_roles,
        watchlist_projects,
    })
}

/// A group document: the typed fields of `/group/<title>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMeta {
    /// The group title, its identity.
    pub title: String,
    /// The group email address, when the document carries one.
    pub email: Option<String>,
    /// The maintainer logins, in server order.
    pub maintainers: Vec<String>,
    /// The member logins, in server order.
    pub members: Vec<String>,
}

/// The field changes a group-meta edit makes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupMetaFields {
    /// Set the group email address.
    pub email: Option<String>,
    /// Clear the group email address.
    pub clear_email: bool,
    /// Add these logins as members.
    pub add_members: Vec<String>,
    /// Remove these logins from the members.
    pub remove_members: Vec<String>,
    /// Add these logins as maintainers.
    pub add_maintainers: Vec<String>,
    /// Remove these logins from the maintainers.
    pub remove_maintainers: Vec<String>,
}

impl GroupMetaFields {
    fn validate(&self) -> Result<(), GeectlError> {
        if self.email.is_some() && self.clear_email {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--email and --clear-email conflict",
            ));
        }
        if let Some(email) = &self.email {
            validate_email(email)?;
        }
        for login in self
            .add_members
            .iter()
            .chain(&self.remove_members)
            .chain(&self.add_maintainers)
            .chain(&self.remove_maintainers)
        {
            if !valid_obs_login(login) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS login name: {login:?}"),
                ));
            }
        }
        for (add, remove, what) in [
            (&self.add_members, &self.remove_members, "member"),
            (
                &self.add_maintainers,
                &self.remove_maintainers,
                "maintainer",
            ),
        ] {
            if let Some(login) = add.iter().find(|login| remove.contains(login)) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("{login} is both added and removed as a {what}"),
                ));
            }
        }
        if self.email.is_none()
            && !self.clear_email
            && self.add_members.is_empty()
            && self.remove_members.is_empty()
            && self.add_maintainers.is_empty()
            && self.remove_maintainers.is_empty()
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a group-meta edit names no field to change",
            ));
        }
        Ok(())
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(email) = &self.email {
            parts.push(format!("email {email}"));
        }
        if self.clear_email {
            parts.push("clear email".to_string());
        }
        for (label, logins) in [
            ("add member", &self.add_members),
            ("remove member", &self.remove_members),
            ("add maintainer", &self.add_maintainers),
            ("remove maintainer", &self.remove_maintainers),
        ] {
            for login in logins {
                parts.push(format!("{label} {login}"));
            }
        }
        parts.join(", ")
    }
}

/// Parse a `<group>` document into its typed fields. Members are
/// the `<person userid/>` entries inside the `<person>` wrapper;
/// maintainers are the `<maintainer userid/>` entries. A document
/// missing its title is `None`.
pub fn parse_group_meta(body: &str) -> Option<GroupMeta> {
    let (_, inner) = meta_envelope(body, "group").ok()?;
    let title = single_element_text(inner, "title", "group", "OBS group response")
        .ok()
        .flatten()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())?;
    let email = single_element_text(inner, "email", "group", "OBS group response")
        .ok()
        .flatten()
        .map(|value| strip_terminal_controls(value.trim()))
        .filter(|value| !value.is_empty());
    let mut maintainers = Vec::new();
    for (element, _) in elements(inner, "maintainer").ok()? {
        if let Some(userid) = tag_attr(&element, "userid") {
            maintainers.push(xml_unescape(&userid));
        }
    }
    let mut members = Vec::new();
    for (_, person_inner) in elements(inner, "person").ok()? {
        for (element, _) in elements(&person_inner, "person").ok()? {
            if let Some(userid) = tag_attr(&element, "userid") {
                members.push(xml_unescape(&userid));
            }
        }
    }
    Some(GroupMeta {
        title,
        email,
        maintainers,
        members,
    })
}

/// Which meta document a blame read annotates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaBlameTarget {
    /// A project's meta (`_project/_meta`).
    Project {
        /// The project.
        project: String,
    },
    /// A package's meta (`_meta` with `meta=1`).
    Package {
        /// The project holding the package.
        project: String,
        /// The package.
        package: String,
    },
    /// A project's prjconf (`_project/_config`).
    Prjconf {
        /// The project.
        project: String,
    },
    /// An attribute document, whole or one attribute.
    Attribute {
        /// Where the attribute lives.
        target: AttributeTarget,
        /// The one attribute, when named.
        attribute: Option<String>,
    },
}

impl MetaBlameTarget {
    /// The target as a phrase for results.
    pub fn describe(&self) -> String {
        match self {
            MetaBlameTarget::Project { project } => format!("project {project} meta"),
            MetaBlameTarget::Package { project, package } => {
                format!("package {project}/{package} meta")
            }
            MetaBlameTarget::Prjconf { project } => format!("project {project} prjconf"),
            MetaBlameTarget::Attribute { target, attribute } => match attribute {
                Some(attribute) => format!("attribute {attribute} of {}", target.describe()),
                None => format!("attributes of {}", target.describe()),
            },
        }
    }

    fn validate(&self) -> Result<(), GeectlError> {
        match self {
            MetaBlameTarget::Project { project } | MetaBlameTarget::Prjconf { project } => {
                validate_name("project", project)
            }
            MetaBlameTarget::Package { project, package } => {
                validate_name("project", project)?;
                validate_name("package", package)
            }
            MetaBlameTarget::Attribute { target, attribute } => {
                AttributeTarget::new(
                    &target.project,
                    target.package.as_deref(),
                    target.subpackage.as_deref(),
                )?;
                if let Some(attribute) = attribute {
                    validate_attribute_name(attribute)?;
                }
                Ok(())
            }
        }
    }
}

/// One annotated line of a blame read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlameLine {
    /// The revision that introduced the line.
    pub rev: u64,
    /// The linked project/package the line came from, when the
    /// blame crosses a link.
    pub link: Option<String>,
    /// Who made that revision.
    pub user: String,
    /// When that revision was made, as the server renders it.
    pub when: String,
    /// The line number in the document.
    pub line: u64,
    /// The line's content.
    pub content: String,
}

/// A blame read: the link legend and the annotated lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaBlame {
    /// The link legend: index and `project/package`, in order.
    pub links: Vec<(u64, String)>,
    /// The annotated lines, in document order.
    pub lines: Vec<BlameLine>,
}

/// Parse the server's blame text. The shape is a link legend
/// (`<n>: project/package` lines and a blank line) when the blame
/// crosses a link, then one `<rev> (<user> <date> <line>) <content>`
/// line per document line, the rev carrying a `<n>:` link prefix
/// in the linked form. A line in neither shape is `None`: an
/// unrecognised blame is an error, never a partial annotation.
pub fn parse_blame(body: &str) -> Option<MetaBlame> {
    let mut links: Vec<(u64, String)> = Vec::new();
    let mut lines = Vec::new();
    let mut in_legend = true;
    for raw in body.lines() {
        if in_legend {
            if raw.trim().is_empty() {
                if links.is_empty() {
                    return None;
                }
                in_legend = false;
                continue;
            }
            if let Some((index, rest)) = parse_blame_legend_line(raw) {
                links.push((index, rest));
                continue;
            }
            in_legend = false;
        }
        lines.push(parse_blame_line(raw, &links)?);
    }
    if in_legend && !links.is_empty() {
        return None;
    }
    Some(MetaBlame { links, lines })
}

fn parse_blame_legend_line(raw: &str) -> Option<(u64, String)> {
    let trimmed = raw.trim_start();
    let (index, rest) = trimmed.split_once(':')?;
    let index: u64 = index.trim().parse().ok()?;
    let rest = rest.trim();
    // A legend entry names a project/package; a blame line's
    // parenthesised annotation never appears here.
    if rest.is_empty() || rest.contains('(') || !rest.contains('/') {
        return None;
    }
    Some((index, rest.to_string()))
}

fn parse_blame_line(raw: &str, links: &[(u64, String)]) -> Option<BlameLine> {
    let open = raw.find(" (")?;
    let rev_part = raw[..open].trim();
    let (link, rev) = match rev_part.split_once(':') {
        Some((index, rev)) => {
            let index: u64 = index.parse().ok()?;
            let link = links
                .iter()
                .find(|(held, _)| *held == index)
                .map(|(_, name)| name.clone())?;
            (Some(link), rev.parse::<u64>().ok()?)
        }
        None => (None, rev_part.parse::<u64>().ok()?),
    };
    let rest = &raw[open + 2..];
    let close = rest.find(") ")?;
    let annotation = &rest[..close];
    let content = &rest[close + 2..];
    // The annotation is `<user padded> <date> <time> <line>`; the
    // user carries no spaces, so the fields split cleanly.
    let mut fields = annotation.split_whitespace();
    let user = fields.next()?.to_string();
    let date = fields.next()?;
    let time = fields.next()?;
    let line: u64 = fields.next()?.parse().ok()?;
    if fields.next().is_some() {
        return None;
    }
    Some(BlameLine {
        rev,
        link,
        user,
        when: format!("{date} {time}"),
        line,
        content: content.to_string(),
    })
}

impl ObsClient<'_> {
    fn require_auth(&self, what: &str) -> Result<(), GeectlError> {
        if self.has_auth() {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("{what} without OBS credentials {CREDENTIALS_HINT}"),
            ))
        }
    }

    /// Read the attributes on `target` (`GET .../_attribute`), or
    /// the one `attribute` when named. `with_defaults` asks the
    /// server for defined default values, `with_project` for the
    /// project values behind a package attribute. Requires
    /// credentials; an unrecognised document is a server error,
    /// never an empty list.
    pub fn attributes(
        &self,
        target: &AttributeTarget,
        attribute: Option<&str>,
        with_defaults: bool,
        with_project: bool,
    ) -> Result<Vec<ObsAttribute>, GeectlError> {
        let target = AttributeTarget::new(
            &target.project,
            target.package.as_deref(),
            target.subpackage.as_deref(),
        )?;
        if with_project && target.package.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "project attribute values need a package attribute target",
            ));
        }
        let mut segments = target.segments();
        if let Some(attribute) = attribute {
            validate_attribute_name(attribute)?;
            segments.push(attribute);
        }
        self.require_auth("reading attributes")?;
        let mut query: Vec<(&str, &str)> = Vec::new();
        if with_defaults {
            query.push(("with_default", "1"));
        }
        if with_project {
            query.push(("with_project", "1"));
        }
        let url = build_url(&self.base, &segments, &query);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_attributes(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS attribute response for {}",
                    target.describe()
                ),
            )
        })
    }

    /// Set `attribute` on `target` to `values` (`POST
    /// .../_attribute`): the values replace the attribute's whole
    /// value list, and an empty list creates the attribute without
    /// values. Requires credentials; dry-run records the plan and
    /// posts nothing. Success is the `<status code="ok"/>` body.
    pub fn set_attribute(
        &self,
        target: &AttributeTarget,
        attribute: &str,
        values: &[String],
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let target = AttributeTarget::new(
            &target.project,
            target.package.as_deref(),
            target.subpackage.as_deref(),
        )?;
        let (namespace, name) = validate_attribute_name(attribute)?;
        if !dry_run.allow(&format!(
            "set attribute {attribute} of {} to [{}]",
            target.describe(),
            values
                .iter()
                .map(|value| truncate_plan_text(value))
                .collect::<Vec<_>>()
                .join(", ")
        )) {
            return Ok(());
        }
        self.require_auth("setting an attribute")?;
        let values_xml: String = values
            .iter()
            .map(|value| format!("<value>{}</value>", xml_escape(value)))
            .collect();
        let body_xml = format!(
            "<attributes><attribute namespace=\"{}\" name=\"{}\">{values_xml}</attribute></attributes>",
            xml_escape(namespace),
            xml_escape(name)
        );
        let url = build_url(&self.base, &target.segments(), &[]);
        let body = self.http.post(&url, &body_xml, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS attribute response for {attribute} of {}",
                    target.describe()
                ),
            ))
        }
    }

    /// Add `values` to `attribute` on `target`, keeping the
    /// values already there and skipping duplicates: the current
    /// values are read first, in both modes, so a dry-run plans
    /// the merged list a live run writes. Returns the merged
    /// values. Requires credentials.
    pub fn add_attribute_values(
        &self,
        target: &AttributeTarget,
        attribute: &str,
        values: &[String],
        dry_run: &DryRun,
    ) -> Result<Vec<String>, GeectlError> {
        if values.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "adding attribute values names no value to add",
            ));
        }
        let current = self.attributes(target, Some(attribute), false, false)?;
        let mut merged: Vec<String> = current
            .iter()
            .find(|held| held.qualified_name() == attribute)
            .map(|held| held.values.clone())
            .unwrap_or_default();
        for value in values {
            if !merged.contains(value) {
                merged.push(value.clone());
            }
        }
        self.set_attribute(target, attribute, &merged, dry_run)?;
        Ok(merged)
    }

    /// Delete `attribute` from `target` (`DELETE
    /// .../_attribute/<attribute>`). Requires credentials;
    /// dry-run records the plan and deletes nothing. Success is
    /// the `<status code="ok"/>` body.
    pub fn delete_attribute(
        &self,
        target: &AttributeTarget,
        attribute: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let target = AttributeTarget::new(
            &target.project,
            target.package.as_deref(),
            target.subpackage.as_deref(),
        )?;
        validate_attribute_name(attribute)?;
        if !dry_run.allow(&format!(
            "delete attribute {attribute} of {}",
            target.describe()
        )) {
            return Ok(());
        }
        self.require_auth("deleting an attribute")?;
        let mut segments = target.segments();
        segments.push(attribute);
        let url = build_url(&self.base, &segments, &[]);
        let body = self.http.delete(&url, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS attribute response for {attribute} of {}",
                    target.describe()
                ),
            ))
        }
    }

    /// List a project's pattern files (`GET
    /// /source/<project>/_pattern`), in name order. Requires
    /// credentials; an unrecognised listing is a server error,
    /// never an empty list.
    pub fn list_patterns(&self, project: &str) -> Result<Vec<PatternEntry>, GeectlError> {
        validate_name("project", project)?;
        self.require_auth("listing patterns")?;
        let url = build_url(&self.base, &["source", project, "_pattern"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_pattern_list(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS pattern list response for {project}"),
            )
        })
    }

    /// Read one pattern file's content (`GET
    /// /source/<project>/_pattern/<name>`). Requires credentials.
    pub fn show_pattern(&self, project: &str, pattern: &str) -> Result<String, GeectlError> {
        validate_name("project", project)?;
        validate_name("pattern", pattern)?;
        self.require_auth("reading a pattern")?;
        let url = build_url(&self.base, &["source", project, "_pattern", pattern], &[]);
        self.http.get_with(&url, &self.credentials)
    }

    /// Write one pattern file (`PUT
    /// /source/<project>/_pattern/<name>`), creating it when it
    /// does not exist. The content must be a `<pattern>` document
    /// whose `<name>` is the pattern being written: a file naming
    /// another pattern refuses before any plan or PUT. Requires
    /// credentials; dry-run records the plan and writes nothing.
    pub fn set_pattern(
        &self,
        project: &str,
        pattern: &str,
        content: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_name("project", project)?;
        validate_name("pattern", pattern)?;
        validate_pattern_content(pattern, content)?;
        if !dry_run.allow(&format!(
            "write pattern {pattern} of {project} ({} bytes)",
            content.len()
        )) {
            return Ok(());
        }
        self.require_auth("writing a pattern")?;
        let url = build_url(&self.base, &["source", project, "_pattern", pattern], &[]);
        let body = self.http.put(&url, content, &self.credentials)?;
        if parse_status_ok(&body) || meta_envelope(&body, "revision").is_ok() {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS pattern response for {pattern} of {project}"),
            ))
        }
    }

    /// Delete one pattern file (`DELETE
    /// /source/<project>/_pattern/<name>`). Requires credentials;
    /// dry-run records the plan and deletes nothing.
    pub fn delete_pattern(
        &self,
        project: &str,
        pattern: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_name("project", project)?;
        validate_name("pattern", pattern)?;
        if !dry_run.allow(&format!("delete pattern {pattern} of {project}")) {
            return Ok(());
        }
        self.require_auth("deleting a pattern")?;
        let url = build_url(&self.base, &["source", project, "_pattern", pattern], &[]);
        let body = self.http.delete(&url, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS pattern response for {pattern} of {project}"),
            ))
        }
    }

    /// Read a user document (`GET /person/<login>`) as typed
    /// fields. Requires credentials.
    pub fn user_meta(&self, login: &str) -> Result<UserMeta, GeectlError> {
        let body = self.user_meta_document(login)?;
        parse_user_meta(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS person response for login {login:?}"),
            )
        })
    }

    fn user_meta_document(&self, login: &str) -> Result<String, GeectlError> {
        if !valid_obs_login(login) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS login name: {login:?}"),
            ));
        }
        self.require_auth("reading a user")?;
        let url = build_url(&self.base, &["person", login], &[]);
        self.http.get_with(&url, &self.credentials)
    }

    /// Edit a user document (`PUT /person/<login>`): the named
    /// fields change, the rest of the document is preserved. The
    /// current document is read first, in both modes; a write
    /// that would change nothing is a skip. Returns the resulting
    /// typed fields and whether they differ from the current
    /// document. Requires credentials; the server stays the
    /// authority on who may edit the account.
    pub fn set_user_meta(
        &self,
        login: &str,
        fields: &UserMetaFields,
        dry_run: &DryRun,
    ) -> Result<(UserMeta, bool), GeectlError> {
        fields.validate()?;
        let current = self.user_meta_document(login)?;
        let mut doc = XmlDoc::parse(&current)?;
        if doc.root_name() != "person" {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS person response for login {login:?}"),
            ));
        }
        set_text_field(
            &mut doc,
            "realname",
            &fields.realname,
            fields.clear_realname,
        )?;
        set_text_field(&mut doc, "email", &fields.email, fields.clear_email)?;
        if let Some(projects) = &fields.watchlist_projects {
            // Replace the watched projects only: watched packages
            // and requests in the current watchlist stay.
            let mut watchlist = match doc.child("watchlist") {
                Some(raw) => XmlDoc::parse(&raw)?,
                None => XmlDoc::parse("<watchlist/>")?,
            };
            watchlist.remove_elements("project");
            for project in projects {
                watchlist
                    .append_element(&format!("<project name=\"{}\"/>", xml_escape(project)))?;
            }
            doc.replace_or_insert_element("watchlist", &watchlist.render())?;
        }
        let edited = doc.render();
        let result = parse_user_meta(&edited).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS person response for login {login:?}"),
            )
        })?;
        if edited == current {
            dry_run.note(&format!("would skip: user meta of {login} already matches"));
            return Ok((result, false));
        }
        if !dry_run.allow(&format!(
            "edit user meta of {login} ({})",
            fields.describe()
        )) {
            return Ok((result, true));
        }
        self.require_auth("editing a user")?;
        let url = build_url(&self.base, &["person", login], &[]);
        let body = self.http.put(&url, &edited, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok((result, true))
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS person response for login {login:?}"),
            ))
        }
    }

    /// Read a group document (`GET /group/<title>`) as typed
    /// fields. Requires credentials.
    pub fn group_meta(&self, title: &str) -> Result<GroupMeta, GeectlError> {
        let body = self.group_meta_document(title)?;
        parse_group_meta(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS group response for group {title:?}"),
            )
        })
    }

    fn group_meta_document(&self, title: &str) -> Result<String, GeectlError> {
        validate_name("group", title)?;
        self.require_auth("reading a group")?;
        let url = build_url(&self.base, &["group", title], &[]);
        self.http.get_with(&url, &self.credentials)
    }

    /// Edit a group document (`PUT /group/<title>`): the named
    /// fields change, the rest of the document is preserved. The
    /// title is the group's identity and does not change here.
    /// The current document is read first, in both modes; a write
    /// that would change nothing is a skip. Returns the resulting
    /// typed fields and whether they differ from the current
    /// document. Requires credentials.
    pub fn set_group_meta(
        &self,
        title: &str,
        fields: &GroupMetaFields,
        dry_run: &DryRun,
    ) -> Result<(GroupMeta, bool), GeectlError> {
        fields.validate()?;
        let current = self.group_meta_document(title)?;
        let held = parse_group_meta(&current).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS group response for group {title:?}"),
            )
        })?;
        let mut doc = XmlDoc::parse(&current)?;
        if doc.root_name() != "group" {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS group response for group {title:?}"),
            ));
        }
        set_text_field(&mut doc, "email", &fields.email, fields.clear_email)?;
        let maintainers = apply_login_changes(
            &held.maintainers,
            &fields.add_maintainers,
            &fields.remove_maintainers,
        );
        if maintainers != held.maintainers {
            doc.remove_elements("maintainer");
            for login in &maintainers {
                doc.append_element(&format!("<maintainer userid=\"{}\"/>", xml_escape(login)))?;
            }
        }
        let members =
            apply_login_changes(&held.members, &fields.add_members, &fields.remove_members);
        if members != held.members {
            let wrapper: String = members
                .iter()
                .map(|login| format!("<person userid=\"{}\"/>", xml_escape(login)))
                .collect();
            doc.replace_or_insert_element("person", &format!("<person>{wrapper}</person>"))?;
        }
        let edited = doc.render();
        let result = parse_group_meta(&edited).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS group response for group {title:?}"),
            )
        })?;
        if edited == current {
            dry_run.note(&format!(
                "would skip: group meta of {title} already matches"
            ));
            return Ok((result, false));
        }
        if !dry_run.allow(&format!(
            "edit group meta of {title} ({})",
            fields.describe()
        )) {
            return Ok((result, true));
        }
        self.require_auth("editing a group")?;
        let url = build_url(&self.base, &["group", title], &[]);
        let body = self.http.put(&url, &edited, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok((result, true))
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS group response for group {title:?}"),
            ))
        }
    }

    /// Read the blame annotation of a meta document
    /// (`view=blame`): who introduced each line, at which
    /// revision. Requires credentials; an unrecognised annotation
    /// is a server error, never a partial one.
    pub fn meta_blame(&self, target: &MetaBlameTarget) -> Result<MetaBlame, GeectlError> {
        target.validate()?;
        self.require_auth("reading meta blame")?;
        let (segments, query): (Vec<&str>, Vec<(&str, &str)>) = match target {
            MetaBlameTarget::Project { project } => (
                vec!["source", project, "_project", "_meta"],
                vec![("view", "blame")],
            ),
            MetaBlameTarget::Package { project, package } => (
                vec!["source", project, package, "_meta"],
                vec![("view", "blame"), ("meta", "1")],
            ),
            MetaBlameTarget::Prjconf { project } => (
                vec!["source", project, "_project", "_config"],
                vec![("view", "blame")],
            ),
            MetaBlameTarget::Attribute {
                target: attribute_target,
                attribute,
            } => {
                let mut segments = attribute_target.segments();
                if let Some(attribute) = attribute {
                    segments.push(attribute);
                }
                (segments, vec![("view", "blame")])
            }
        };
        let url = build_url(&self.base, &segments, &query);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_blame(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS blame response for {}", target.describe()),
            )
        })
    }
}

fn set_text_field(
    doc: &mut XmlDoc,
    name: &str,
    value: &Option<String>,
    clear: bool,
) -> Result<(), GeectlError> {
    if let Some(value) = value {
        doc.replace_or_insert_element(name, &format!("<{name}>{}</{name}>", xml_escape(value)))
    } else if clear {
        doc.remove_elements(name);
        Ok(())
    } else {
        Ok(())
    }
}

fn apply_login_changes(held: &[String], add: &[String], remove: &[String]) -> Vec<String> {
    let mut result: Vec<String> = held
        .iter()
        .filter(|login| !remove.contains(login))
        .cloned()
        .collect();
    for login in add {
        if !result.contains(login) {
            result.push(login.clone());
        }
    }
    result
}

fn validate_pattern_content(pattern: &str, content: &str) -> Result<(), GeectlError> {
    let invalid = |why: &str| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("pattern {pattern} content {why}"),
        )
    };
    if content.trim().is_empty() {
        return Err(invalid("is empty"));
    }
    let doc = XmlDoc::parse(content).map_err(|_| invalid("is not an XML document"))?;
    if doc.root_name() != "pattern" {
        return Err(invalid("does not have a <pattern> root"));
    }
    let (_, inner) =
        meta_envelope(content, "pattern").map_err(|_| invalid("is not a <pattern> document"))?;
    let name = single_element_text(inner, "name", "pattern", "pattern content")
        .map_err(|_| invalid("carries no single <name>"))?;
    match name {
        Some(name) if name.trim() == pattern => Ok(()),
        Some(_) => Err(invalid("names a different pattern in its <name>")),
        None => Err(invalid("carries no <name>")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    fn client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    #[test]
    fn attribute_name_validation() {
        assert_eq!(
            validate_attribute_name("OBS:Maintained").unwrap(),
            ("OBS", "Maintained")
        );
        for bad in ["Maintained", "OBS:", ":Maintained", "OBS:A:B", "OB S:X", ""] {
            assert!(validate_attribute_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn attribute_target_needs_package_for_subpackage() {
        assert!(AttributeTarget::new("devel:example", None, Some("sub")).is_err());
        assert!(AttributeTarget::new("devel:example", Some("foo"), Some("sub")).is_ok());
        assert!(AttributeTarget::new("not a project!", None, None).is_err());
    }

    #[test]
    fn attributes_read_parses_values() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:example/foo/_attribute",
            "<attributes><attribute namespace=\"OBS\" name=\"Maintained\"/><attribute namespace=\"OBS\" name=\"QualityCategory\"><value>Development</value><value>Stable</value></attribute></attributes>",
        );
        let target = AttributeTarget::new("devel:example", Some("foo"), None).unwrap();
        let attributes = client(&http)
            .attributes(&target, None, false, false)
            .expect("attributes read");
        assert_eq!(attributes.len(), 2);
        assert_eq!(attributes[0].qualified_name(), "OBS:Maintained");
        assert!(attributes[0].values.is_empty());
        assert_eq!(attributes[1].values, vec!["Development", "Stable"]);
    }

    #[test]
    fn attributes_read_with_defaults_and_project_flags() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:example/foo/_attribute/OBS:Maintained?with_default=1&with_project=1",
            "<attributes/>",
        );
        let target = AttributeTarget::new("devel:example", Some("foo"), None).unwrap();
        let attributes = client(&http)
            .attributes(&target, Some("OBS:Maintained"), true, true)
            .expect("attributes read");
        assert!(attributes.is_empty());
    }

    #[test]
    fn attributes_with_project_refuses_a_project_target() {
        let http = FakeHttp::new();
        let target = AttributeTarget::new("devel:example", None, None).unwrap();
        let err = client(&http)
            .attributes(&target, None, false, true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn set_attribute_posts_the_values() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/devel:example/_attribute",
            "<status code=\"ok\" />",
        );
        let target = AttributeTarget::new("devel:example", None, None).unwrap();
        let dry = DryRun::new(false);
        client(&http)
            .set_attribute(
                &target,
                "OBS:QualityCategory",
                &["Development".to_string()],
                &dry,
            )
            .expect("attribute sets");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            "<attributes><attribute namespace=\"OBS\" name=\"QualityCategory\"><value>Development</value></attribute></attributes>"
        );
    }

    #[test]
    fn set_attribute_dry_run_records_the_plan_and_posts_nothing() {
        let http = FakeHttp::new();
        let target = AttributeTarget::new("devel:example", Some("foo"), None).unwrap();
        let dry = DryRun::new(true);
        client(&http)
            .set_attribute(&target, "OBS:Maintained", &[], &dry)
            .expect("dry-run attribute records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: set attribute OBS:Maintained of devel:example/foo to []"
                    .to_string()
            ]
        );
    }

    #[test]
    fn add_attribute_values_merges_and_dedups() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:example/_attribute/OBS:QualityCategory",
                "<attributes><attribute namespace=\"OBS\" name=\"QualityCategory\"><value>Development</value></attribute></attributes>",
            )
            .with_post(
                "https://api.opensuse.org/source/devel:example/_attribute",
                "<status code=\"ok\" />",
            );
        let target = AttributeTarget::new("devel:example", None, None).unwrap();
        let dry = DryRun::new(false);
        let merged = client(&http)
            .add_attribute_values(
                &target,
                "OBS:QualityCategory",
                &["Development".to_string(), "Stable".to_string()],
                &dry,
            )
            .expect("values add");
        assert_eq!(merged, vec!["Development", "Stable"]);
        assert!(http.post_calls()[0].1.contains("<value>Stable</value>"));
    }

    #[test]
    fn delete_attribute_deletes_the_named_attribute() {
        let http = FakeHttp::new().with_delete(
            "https://api.opensuse.org/source/devel:example/_attribute/OBS:Maintained",
            "<status code=\"ok\" />",
        );
        let target = AttributeTarget::new("devel:example", None, None).unwrap();
        let dry = DryRun::new(false);
        client(&http)
            .delete_attribute(&target, "OBS:Maintained", &dry)
            .expect("attribute deletes");
        assert_eq!(http.delete_calls().len(), 1);
    }

    #[test]
    fn pattern_list_parses_entries_sorted() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:example/_pattern",
            "<directory name=\"_pattern\" rev=\"3\"><entry name=\"zebra\" md5=\"abc\" size=\"10\"/><entry name=\"alpha\"/></directory>",
        );
        let patterns = client(&http)
            .list_patterns("devel:example")
            .expect("patterns list");
        assert_eq!(patterns.len(), 2);
        assert_eq!(patterns[0].name, "alpha");
        assert_eq!(patterns[1].size, Some(10));
    }

    const PATTERN_XML: &str = "<pattern xmlns=\"http://novell.com/package/metadata/suse/pattern\"><name>alpha</name><summary>Alpha</summary></pattern>";

    #[test]
    fn pattern_show_and_set_round_trip() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:example/_pattern/alpha",
                PATTERN_XML,
            )
            .with_put(
                "https://api.opensuse.org/source/devel:example/_pattern/alpha",
                "<revision rev=\"4\"/>",
            );
        let obs = client(&http);
        assert_eq!(
            obs.show_pattern("devel:example", "alpha").unwrap(),
            PATTERN_XML
        );
        let dry = DryRun::new(false);
        obs.set_pattern("devel:example", "alpha", PATTERN_XML, &dry)
            .expect("pattern writes");
        assert_eq!(http.put_calls()[0].1, PATTERN_XML);
    }

    #[test]
    fn set_pattern_refuses_a_mismatched_name() {
        let http = FakeHttp::new();
        let dry = DryRun::new(true);
        let err = client(&http)
            .set_pattern("devel:example", "beta", PATTERN_XML, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(dry.plan().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn delete_pattern_deletes() {
        let http = FakeHttp::new().with_delete(
            "https://api.opensuse.org/source/devel:example/_pattern/alpha",
            "<status code=\"ok\" />",
        );
        let dry = DryRun::new(false);
        client(&http)
            .delete_pattern("devel:example", "alpha", &dry)
            .expect("pattern deletes");
        assert_eq!(http.delete_calls().len(), 1);
    }

    const USER_XML: &str = "<person><login>alice</login><email>alice@example.com</email><realname>Alice A</realname><state>confirmed</state><globalrole>Admin</globalrole><watchlist><project name=\"home:alice\"/><package project=\"devel:example\" name=\"foo\"/></watchlist></person>";

    #[test]
    fn user_meta_parses_typed_fields() {
        let http = FakeHttp::new().with_get("https://api.opensuse.org/person/alice", USER_XML);
        let user = client(&http).user_meta("alice").expect("user reads");
        assert_eq!(user.email.as_deref(), Some("alice@example.com"));
        assert_eq!(user.global_roles, vec!["Admin"]);
        assert_eq!(user.watchlist_projects, vec!["home:alice"]);
    }

    #[test]
    fn set_user_meta_edits_fields_and_preserves_the_rest() {
        let http = FakeHttp::new()
            .with_get("https://api.opensuse.org/person/alice", USER_XML)
            .with_put(
                "https://api.opensuse.org/person/alice",
                "<status code=\"ok\" />",
            );
        let fields = UserMetaFields {
            realname: Some("Alice B".to_string()),
            watchlist_projects: Some(vec!["devel:example".to_string()]),
            ..Default::default()
        };
        let dry = DryRun::new(false);
        let (user, changed) = client(&http)
            .set_user_meta("alice", &fields, &dry)
            .expect("user edits");
        assert!(changed);
        assert_eq!(user.realname.as_deref(), Some("Alice B"));
        assert_eq!(user.watchlist_projects, vec!["devel:example"]);
        let put = &http.put_calls()[0].1;
        assert!(put.contains("<state>confirmed</state>"), "{put}");
        assert!(put.contains("<globalrole>Admin</globalrole>"), "{put}");
        assert!(put.contains("<email>alice@example.com</email>"), "{put}");
        assert!(
            put.contains("<package project=\"devel:example\" name=\"foo\"/>"),
            "{put}"
        );
    }

    #[test]
    fn set_user_meta_no_change_is_a_skip() {
        let http = FakeHttp::new().with_get("https://api.opensuse.org/person/alice", USER_XML);
        let fields = UserMetaFields {
            realname: Some("Alice A".to_string()),
            ..Default::default()
        };
        let dry = DryRun::new(false);
        let (_, changed) = client(&http)
            .set_user_meta("alice", &fields, &dry)
            .expect("no-change user edit skips");
        assert!(!changed);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_user_meta_refuses_conflicting_and_empty_fields() {
        let http = FakeHttp::new();
        let dry = DryRun::new(false);
        let fields = UserMetaFields {
            email: Some("a@example.com".to_string()),
            clear_email: true,
            ..Default::default()
        };
        assert_eq!(
            client(&http)
                .set_user_meta("alice", &fields, &dry)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            client(&http)
                .set_user_meta("alice", &UserMetaFields::default(), &dry)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert!(http.get_calls().is_empty());
    }

    const GROUP_XML: &str = "<group><title>editors</title><email>editors@example.com</email><maintainer userid=\"alice\"/><person><person userid=\"alice\"/><person userid=\"bob\"/></person></group>";

    #[test]
    fn group_meta_parses_typed_fields() {
        let http = FakeHttp::new().with_get("https://api.opensuse.org/group/editors", GROUP_XML);
        let group = client(&http).group_meta("editors").expect("group reads");
        assert_eq!(group.maintainers, vec!["alice"]);
        assert_eq!(group.members, vec!["alice", "bob"]);
    }

    #[test]
    fn set_group_meta_adds_and_removes_logins() {
        let http = FakeHttp::new()
            .with_get("https://api.opensuse.org/group/editors", GROUP_XML)
            .with_put(
                "https://api.opensuse.org/group/editors",
                "<status code=\"ok\" />",
            );
        let fields = GroupMetaFields {
            add_members: vec!["carol".to_string()],
            remove_members: vec!["bob".to_string()],
            add_maintainers: vec!["carol".to_string()],
            ..Default::default()
        };
        let dry = DryRun::new(false);
        let (group, changed) = client(&http)
            .set_group_meta("editors", &fields, &dry)
            .expect("group edits");
        assert!(changed);
        assert_eq!(group.members, vec!["alice", "carol"]);
        assert_eq!(group.maintainers, vec!["alice", "carol"]);
        let put = &http.put_calls()[0].1;
        assert!(put.contains("<title>editors</title>"), "{put}");
        assert!(put.contains("<email>editors@example.com</email>"), "{put}");
    }

    #[test]
    fn set_group_meta_refuses_add_and_remove_of_one_login() {
        let http = FakeHttp::new();
        let fields = GroupMetaFields {
            add_members: vec!["bob".to_string()],
            remove_members: vec!["bob".to_string()],
            ..Default::default()
        };
        let dry = DryRun::new(false);
        let err = client(&http)
            .set_group_meta("editors", &fields, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn blame_parses_plain_lines() {
        let body = "  10 (Admin        2023-03-09 11:46:01     1) <attributes>\n  12 (Iggy         2023-03-13 14:46:01     5)   <attribute namespace=\"OBS\" name=\"MakeOriginOlder\"/>\n";
        let blame = parse_blame(body).expect("blame parses");
        assert!(blame.links.is_empty());
        assert_eq!(blame.lines.len(), 2);
        assert_eq!(blame.lines[0].rev, 10);
        assert_eq!(blame.lines[0].user, "Admin");
        assert_eq!(blame.lines[0].when, "2023-03-09 11:46:01");
        assert_eq!(blame.lines[0].line, 1);
        assert_eq!(blame.lines[0].content, "<attributes>");
        assert_eq!(blame.lines[1].line, 5);
    }

    #[test]
    fn blame_parses_the_link_legend() {
        let body = "      1: devel:example/foo\n\n   1:3 (alice        2023-03-09 11:46:01     1) <package name=\"foo\">\n     4 (bob          2023-03-10 11:46:01     2) </package>\n";
        let blame = parse_blame(body).expect("linked blame parses");
        assert_eq!(blame.links, vec![(1, "devel:example/foo".to_string())]);
        assert_eq!(blame.lines[0].link.as_deref(), Some("devel:example/foo"));
        assert_eq!(blame.lines[0].rev, 3);
        assert_eq!(blame.lines[1].link, None);
        assert_eq!(blame.lines[1].rev, 4);
    }

    #[test]
    fn blame_refuses_an_unrecognised_line() {
        assert!(parse_blame("not blame at all\n").is_none());
        assert!(parse_blame("  10 (Admin 2023-03-09 1) x\n").is_none());
    }

    #[test]
    fn meta_blame_reads_each_target_shape() {
        let body = "   1 (alice        2023-03-09 11:46:01     1) <project name=\"x\"/>\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:example/_project/_meta?view=blame",
                body,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:example/foo/_meta?view=blame&meta=1",
                body,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:example/_project/_config?view=blame",
                body,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:example/_attribute/OBS:Maintained?view=blame",
                body,
            );
        let obs = client(&http);
        for target in [
            MetaBlameTarget::Project {
                project: "devel:example".to_string(),
            },
            MetaBlameTarget::Package {
                project: "devel:example".to_string(),
                package: "foo".to_string(),
            },
            MetaBlameTarget::Prjconf {
                project: "devel:example".to_string(),
            },
            MetaBlameTarget::Attribute {
                target: AttributeTarget::new("devel:example", None, None).unwrap(),
                attribute: Some("OBS:Maintained".to_string()),
            },
        ] {
            let blame = obs.meta_blame(&target).expect("blame reads");
            assert_eq!(blame.lines.len(), 1);
        }
        assert_eq!(http.get_calls().len(), 4);
    }
}
