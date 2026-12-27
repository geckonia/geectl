//! SLE/SLFO membership: whether a package submitted to a target
//! project would be declined as SLE-base or SLFO, so the caller
//! routes it through the SLE workflow (or the Leap feature-request
//! route) instead of filing a submit request check_source refuses.
//!
//! The decision mirrors upstream `check_source.py`
//! (openSUSE-release-tools): the target project's `OSRT:Config`
//! attribute carries INI keys layered over the release-tools
//! defaults (a present-but-blank value overrides its default,
//! as upstream layering does). Meta (`00*`/`_*`) and
//! `patchinfo.*` packages are accepted before the SLE block, so
//! they are never declined. `check-source-allow-source-in-sle`
//! defaults to true and reads through upstream `str2bool`;
//! when it is false, a package that exists in
//! `check-source-sle-project` is SLE-base, and a package listed in
//! the `check-source-slfo-packagelist-file` of the target's
//! pseudometa package is SLFO. The attribute read is authenticated
//! like every other read here: the unauthenticated route answers
//! 401, and a client cannot be constructed without credentials.
//!
//! Fail-closed throughout: a malformed config, a malformed
//! packagelist, or a failed read is an error, never `NotSle`.
//! No config recorded is the empty `<attributes/>` answer the
//! server gives for a project carrying no `OSRT:Config`, or,
//! on an instance with no such attribute type at all, the 404
//! naming that missing type; only those answers leave the
//! defaults standing. Any other 404 is an unknown project,
//! never an absent config. A verdict of
//! `NotSle` means the config was read (or proven absent) and
//! neither decline applies.

use std::collections::BTreeMap;

use super::ObsClient;
use super::common::{open_xml_document, tag_attr, tag_attr_names, tag_has_duplicate_attr};
use super::common::{validate_obs_names, validate_project_package};
use super::valid_obs_filename;
use crate::error::{ErrorKind, GeectlError};
use crate::obs_name::valid_obs_name;
use crate::url::build_url;
use crate::xml::{XmlChild, XmlChildren, xml_content_blank, xml_unescape};

/// The SLE routing config of one target project: the
/// `OSRT:Config` keys the membership decision reads, with the
/// release-tools defaults already applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SleRoutingConfig {
    /// `check-source-allow-source-in-sle` (default true): when
    /// true, neither decline applies and membership is `NotSle`
    /// without further reads, exactly as upstream. A present
    /// value reads through upstream `str2bool`: only
    /// yes/true/t/1 (any case) is true, so a blank or other
    /// value overrides the default to false.
    pub allow_source_in_sle: bool,
    /// `check-source-sle-project`: the SLE project whose package
    /// set marks SLE-base packages, when configured.
    pub sle_project: Option<String>,
    /// `check-source-slfo-packagelist-file`: the packagelist file
    /// in the pseudometa package, when configured.
    pub slfo_packagelist_file: Option<String>,
    /// The project holding the pseudometa package: from
    /// `pseudometa_package` when it names `project/package`, else
    /// the release-tools default for the target (its staging
    /// project for Factory/Leap, the target itself otherwise).
    pub pseudometa_project: String,
    /// The pseudometa package name (default `dashboard` in the
    /// staging project, `00Meta` in the target itself). Empty
    /// when the config sets `pseudometa_package` blank: the
    /// blank overrides the default upstream and disables the
    /// SLFO packagelist read.
    pub pseudometa_package: String,
    /// `required-source-maintainer`: the group that must be an
    /// explicit maintainer of a source project filed to this
    /// target. Factory defaults to `factory-maintainers`; its
    /// ports and every other target carry no requirement
    /// unless their own config names one, never a guessed
    /// name. A blank value overrides the default to none.
    pub required_source_maintainer: Option<String>,
    /// `devel-whitelist`: source projects accepted as devel
    /// projects of Factory even when no package records them
    /// as such. Parsed from any target's config, consumed by
    /// the Factory membership guard only: the devel mapping
    /// it complements is Factory's, so no other target's
    /// whitelist authorizes a filing.
    pub devel_whitelist: Vec<String>,
    /// `devel-project-enforce`: whether a Factory filing with
    /// no recorded devel must come from a known devel
    /// project. Factory defaults to true. Parsed from any
    /// target's config, consumed by the Factory membership
    /// guard only; enabling it on another target changes no
    /// filing guard.
    pub devel_project_enforce: bool,
}

/// Which SLE decline applies to a package in a target project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SleMembershipKind {
    /// Neither decline applies: the package may be submitted to
    /// the target directly.
    NotSle,
    /// The package exists in the configured SLE project: submit
    /// to that project through the SLE workflow instead.
    SleBase {
        /// The SLE project carrying the package.
        sle_project: String,
    },
    /// The package is listed in the SLFO packagelist: updating it
    /// from SLFO goes through a Leap feature request, not a
    /// direct submit.
    Slfo {
        /// The project holding the packagelist.
        pseudometa_project: String,
        /// The package holding the packagelist.
        pseudometa_package: String,
        /// The packagelist file that lists the package.
        packagelist_file: String,
    },
}

impl SleMembershipKind {
    /// The verdict as a stable spelling for CLI/JSON output.
    pub fn as_str(&self) -> &'static str {
        match self {
            SleMembershipKind::NotSle => "not-sle",
            SleMembershipKind::SleBase { .. } => "sle-base",
            SleMembershipKind::Slfo { .. } => "slfo",
        }
    }
}

/// The membership verdict for one (target project, package) pair,
/// with the config it was decided from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SleMembership {
    /// The target's routing config, defaults applied.
    pub config: SleRoutingConfig,
    /// The verdict.
    pub kind: SleMembershipKind,
}

/// Whether `package` is accepted before the SLE block upstream:
/// meta (`00*`/`_*`) and `patchinfo.*` packages are never
/// declined as SLE-base or SLFO. The one kind test the
/// membership leaf and the filing guard share, so the verdict
/// and the guard cannot drift apart.
pub(crate) fn accepted_before_sle_block(package: &str) -> bool {
    package.starts_with("00") || package.starts_with('_') || package.starts_with("patchinfo.")
}

fn malformed(what: String) -> GeectlError {
    GeectlError::new(ErrorKind::ServerError, what)
}

/// The pseudometa coordinates the release-tools defaults give a
/// target with no `pseudometa_package` override: Factory, Leap,
/// and their ARM ports keep `dashboard` in their staging project
/// (`<target>:Staging`, so `openSUSE:Factory:ARM:Staging` and
/// `openSUSE:Leap:<version>:ARM:Staging` for the ports), every
/// other target keeps `00Meta` in itself.
fn default_pseudometa(target_project: &str) -> (String, String) {
    let leap_version = target_project
        .strip_prefix("openSUSE:Leap:")
        .map(|rest| rest.strip_suffix(":ARM").unwrap_or(rest));
    let is_distribution = matches!(target_project, "openSUSE:Factory" | "openSUSE:Factory:ARM")
        || leap_version.is_some_and(|version| {
            !version.is_empty() && version.chars().all(|c| c.is_ascii_digit() || c == '.')
        });
    if is_distribution {
        return (format!("{target_project}:Staging"), "dashboard".to_string());
    }
    (target_project.to_string(), "00Meta".to_string())
}

/// Parse the INI body of an `OSRT:Config` attribute value into a
/// key/value map, with ConfigParser's shape: keys are
/// case-insensitive (stored lowercase), `=` and `:` delimit,
/// `#`/`;` lines comment, a line indented deeper than the key
/// line continues its value (key lines themselves may be
/// indented, as a human-edited attribute indents them), and
/// `%(key)s` interpolates another key (`%%` is a literal
/// percent). A line that fits none of that, a duplicate key, or
/// an interpolation naming no key is malformed — upstream raises
/// on each, and a config that cannot be read must never read as
/// the defaults.
fn parse_config_ini(
    body: &str,
    target_project: &str,
) -> Result<BTreeMap<String, String>, GeectlError> {
    let bad = |line: &str| {
        malformed(format!(
            "unexpected OSRT:Config for {target_project}: malformed config line {line:?}"
        ))
    };
    let mut raw: BTreeMap<String, String> = BTreeMap::new();
    let mut last_key: Option<String> = None;
    let mut last_key_indent = 0usize;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        if let Some(key) = &last_key
            && indent > last_key_indent
        {
            // A continuation of the previous value: indented
            // deeper than its key line, as ConfigParser reads it.
            // A key line at or below that indent is a new key,
            // however the whole config is indented.
            let value = raw.get_mut(key).expect("last key was inserted");
            value.push('\n');
            value.push_str(trimmed);
            continue;
        }
        let Some(at) = trimmed.find(['=', ':']) else {
            return Err(bad(line));
        };
        let key = trimmed[..at].trim().to_ascii_lowercase();
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            return Err(bad(line));
        }
        let value = trimmed[at + 1..].trim().to_string();
        if raw.insert(key.clone(), value).is_some() {
            return Err(malformed(format!(
                "unexpected OSRT:Config for {target_project}: duplicate config key {key:?}"
            )));
        }
        last_key = Some(key);
        last_key_indent = indent;
    }
    // Interpolation resolves against the raw map, recursively
    // like ConfigParser's expansion; a cycle or an unknown key
    // is malformed. Every value expands here, not only the keys
    // this leaf reads: upstream materializes the whole config,
    // so a broken reference anywhere fails the load there and
    // must fail it here too, never read as a usable config.
    for value in raw.values() {
        interpolate(value, &raw, target_project, 0)?;
    }
    Ok(raw)
}

/// Expand `%(key)s` references in `value` against `raw`.
fn interpolate(
    value: &str,
    raw: &BTreeMap<String, String>,
    target_project: &str,
    depth: usize,
) -> Result<String, GeectlError> {
    if depth > 10 {
        return Err(malformed(format!(
            "unexpected OSRT:Config for {target_project}: config interpolation does not terminate in {value:?}"
        )));
    }
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        if let Some(tail) = tail.strip_prefix('%') {
            out.push('%');
            rest = tail;
            continue;
        }
        let Some(tail) = tail.strip_prefix('(') else {
            return Err(malformed(format!(
                "unexpected OSRT:Config for {target_project}: malformed interpolation in {value:?}"
            )));
        };
        let Some(end) = tail.find(")s") else {
            return Err(malformed(format!(
                "unexpected OSRT:Config for {target_project}: malformed interpolation in {value:?}"
            )));
        };
        let key = tail[..end].to_ascii_lowercase();
        let Some(replacement) = raw.get(&key) else {
            return Err(malformed(format!(
                "unexpected OSRT:Config for {target_project}: interpolation names unknown key {key:?}"
            )));
        };
        out.push_str(&interpolate(replacement, raw, target_project, depth + 1)?);
        rest = &tail[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// One config key's interpolated value; `None` only when the
/// key is absent. A present-but-blank value stays `Some("")`:
/// upstream layers the remote config over the defaults, so a
/// blank overrides its default instead of reading as unset, and
/// each key's blank meaning is decided where it is consumed.
/// The value is not trimmed here — the parser already stripped
/// the key line, and `str2bool` must see a continuation value
/// exactly as ConfigParser returns it.
fn config_value(
    raw: &BTreeMap<String, String>,
    key: &str,
    target_project: &str,
) -> Result<Option<String>, GeectlError> {
    let Some(value) = raw.get(key) else {
        return Ok(None);
    };
    Ok(Some(interpolate(value, raw, target_project, 0)?))
}

/// A config value that names something: trimmed, with a blank
/// reading as unset. For the project/file keys, whose upstream
/// defaults are themselves empty, blank and absent agree.
fn named_config_value(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Build the routing config from the attribute body (`None` when
/// the target records no `OSRT:Config`, so the defaults stand).
pub(crate) fn routing_config(
    body: Option<&str>,
    target_project: &str,
) -> Result<SleRoutingConfig, GeectlError> {
    let raw = match body {
        Some(body) => parse_config_ini(body, target_project)?,
        None => BTreeMap::new(),
    };
    // Upstream str2bool: only yes/true/t/1 (any case) is true.
    // A blank value overrides the default true to false, and so
    // does any other non-true value — neither is an error.
    let allow_source_in_sle =
        match config_value(&raw, "check-source-allow-source-in-sle", target_project)? {
            None => true,
            Some(value) => matches!(
                value.to_ascii_lowercase().as_str(),
                "yes" | "true" | "t" | "1"
            ),
        };
    let sle_project = named_config_value(config_value(
        &raw,
        "check-source-sle-project",
        target_project,
    )?);
    if let Some(project) = &sle_project
        && !valid_obs_name(project)
    {
        return Err(malformed(format!(
            "unexpected OSRT:Config for {target_project}: check-source-sle-project is not a project name: {project:?}"
        )));
    }
    let slfo_packagelist_file = named_config_value(config_value(
        &raw,
        "check-source-slfo-packagelist-file",
        target_project,
    )?);
    if let Some(file) = &slfo_packagelist_file
        && !valid_obs_filename(file)
    {
        return Err(malformed(format!(
            "unexpected OSRT:Config for {target_project}: check-source-slfo-packagelist-file is not a filename: {file:?}"
        )));
    }
    let (pseudometa_project, pseudometa_package, pseudometa_blank) =
        match config_value(&raw, "pseudometa_package", target_project)? {
            None => {
                let (project, package) = default_pseudometa(target_project);
                (project, package, false)
            }
            // A blank pseudometa_package overrides the default
            // with '' upstream, disabling the SLFO read. Only
            // the wholly blank value disables it: a pair with an
            // empty segment is malformed, never a disable.
            Some(value) if value.trim().is_empty() => {
                (target_project.to_string(), String::new(), true)
            }
            Some(value) => match value.trim().split_once('/') {
                Some((project, package)) => (project.to_string(), package.to_string(), false),
                None => (target_project.to_string(), value.trim().to_string(), false),
            },
        };
    if !valid_obs_name(&pseudometa_project)
        || !valid_obs_name(&pseudometa_package)
            && !(pseudometa_blank && pseudometa_package.is_empty())
    {
        return Err(malformed(format!(
            "unexpected OSRT:Config for {target_project}: pseudometa_package is not a project/package pair: {pseudometa_project:?}/{pseudometa_package:?}"
        )));
    }
    let is_factory = target_project == "openSUSE:Factory";
    let required_source_maintainer =
        match config_value(&raw, "required-source-maintainer", target_project)? {
            None if is_factory => Some("factory-maintainers".to_string()),
            None => None,
            Some(value) => named_config_value(Some(value)),
        };
    if let Some(group) = &required_source_maintainer
        && !valid_obs_name(group)
    {
        return Err(malformed(format!(
            "unexpected OSRT:Config for {target_project}: required-source-maintainer is not a group name: {group:?}"
        )));
    }
    let devel_whitelist = match config_value(&raw, "devel-whitelist", target_project)? {
        None => Vec::new(),
        Some(value) => value.split_whitespace().map(str::to_string).collect(),
    };
    for project in &devel_whitelist {
        if !valid_obs_name(project) {
            return Err(malformed(format!(
                "unexpected OSRT:Config for {target_project}: devel-whitelist entry is not a project name: {project:?}"
            )));
        }
    }
    let devel_project_enforce = match config_value(&raw, "devel-project-enforce", target_project)? {
        None => is_factory,
        Some(value) => matches!(
            value.to_ascii_lowercase().as_str(),
            "yes" | "true" | "t" | "1"
        ),
    };
    Ok(SleRoutingConfig {
        allow_source_in_sle,
        sle_project,
        slfo_packagelist_file,
        pseudometa_project,
        pseudometa_package,
        required_source_maintainer,
        devel_whitelist,
        devel_project_enforce,
    })
}

/// The single `<value>` text of one project attribute
/// (`_attribute/<namespace>:<name>`) response. The server
/// answers a project carrying no such attribute with an empty
/// `<attributes/>` document, and only that answer is `None`:
/// an attribute element naming anything else — beside the
/// matching one included — a duplicate, or a missing or
/// blank value is malformed, never an absent attribute. The
/// root carries no attributes of its own, and its inner
/// carries whitespace, comments, and direct `<attribute>`
/// children only — junk text, a foreign element, or an
/// attribute nested in a wrapper is malformed, never an
/// absent attribute either. The attribute element carries
/// exactly its `namespace` and `name` attributes and only
/// its `<value>`, which carries no attributes and whose
/// inner is pure text: literal markup inside it (an
/// element, comment, CDATA section, or processing
/// instruction) is malformed, never part of the value. An
/// unknown attribute on any of the three elements is
/// unmodeled content and refuses the same way. The server
/// escapes the value text, so a `<` in the value arrives
/// entity-escaped and stays valid.
/// Shared by the `OSRT:Config` routing read and the
/// `OBS:UpdateProject` proof leaf, so the empty-attribute
/// shape is judged once.
pub(crate) fn parse_project_attribute(
    body: &str,
    target_project: &str,
    namespace: &str,
    name: &str,
) -> Result<Option<String>, GeectlError> {
    let subject = format!("{namespace}:{name}");
    let doc = open_xml_document(body, "attributes", "attribute").map_err(|_| {
        malformed(format!(
            "unexpected {subject} response for {target_project}: not an <attributes> document"
        ))
    })?;
    if tag_has_duplicate_attr(doc.open_tag) || !tag_attr_names(doc.open_tag).is_empty() {
        return Err(malformed(format!(
            "unexpected {subject} response for {target_project}: malformed <attributes> element"
        )));
    }
    let inner = doc.inner.unwrap_or("");
    // Direct children only, judged strictly: a descendant
    // search would read junk or a foreign wrapper as an
    // absent attribute (or a nested attribute as a present
    // one), and an absent `OSRT:Config` leaves the allowing
    // routing defaults standing.
    let mut attributes: Vec<(&str, &str)> = Vec::new();
    for child in XmlChildren::new(inner) {
        match child {
            Ok(XmlChild::Text { text, .. }) if xml_content_blank(&xml_unescape(text)) => {}
            Ok(XmlChild::Comment { .. }) => {}
            Ok(XmlChild::Element {
                start,
                name: "attribute",
                tag_end,
                close_start,
                self_closing,
                ..
            }) => {
                let open = &inner[start + 1 + "attribute".len()..tag_end - 1];
                // A duplicate or malformed attribute refuses:
                // the values are read from the open tag, never
                // first-wins.
                if tag_has_duplicate_attr(open) {
                    return Err(malformed(format!(
                        "unexpected {subject} response for {target_project}: malformed <attribute> element"
                    )));
                }
                let attr_inner = if self_closing {
                    ""
                } else {
                    &inner[tag_end..close_start]
                };
                attributes.push((open, attr_inner));
            }
            _ => {
                return Err(malformed(format!(
                    "unexpected {subject} response for {target_project}: <attributes> carries content besides the attribute"
                )));
            }
        }
    }
    if attributes.is_empty() {
        return Ok(None);
    }
    let mut found: Vec<&str> = Vec::new();
    for (open, attr_inner) in &attributes {
        // Exactly `namespace` and `name`: an unknown attribute
        // is unmodeled content beside the judged identity.
        let mut attr_names = tag_attr_names(open);
        attr_names.sort();
        if attr_names != ["name", "namespace"] {
            return Err(malformed(format!(
                "unexpected {subject} response for {target_project}: malformed <attribute> element"
            )));
        }
        let attr_namespace = tag_attr(open, "namespace").map(|v| xml_unescape(&v));
        let attr_name = tag_attr(open, "name").map(|v| xml_unescape(&v));
        if attr_namespace.as_deref() != Some(namespace) || attr_name.as_deref() != Some(name) {
            // The endpoint answers for the one attribute it
            // was asked for: a foreign attribute, beside the
            // matching one or instead of it, is not that
            // answer.
            return Err(malformed(format!(
                "unexpected {subject} response for {target_project}: foreign attribute {attr_namespace:?}:{attr_name:?}"
            )));
        }
        found.push(attr_inner);
    }
    let [attr_inner] = found.as_slice() else {
        return Err(malformed(format!(
            "unexpected {subject} response for {target_project}: {} {subject} attributes, expected one",
            found.len()
        )));
    };
    // The attribute element carries only its single
    // `<value>`, under the same strictness as the root.
    let mut values: Vec<&str> = Vec::new();
    for child in XmlChildren::new(attr_inner) {
        match child {
            Ok(XmlChild::Text { text, .. }) if xml_content_blank(&xml_unescape(text)) => {}
            Ok(XmlChild::Comment { .. }) => {}
            Ok(XmlChild::Element {
                start,
                name: "value",
                tag_end,
                close_start,
                self_closing,
                ..
            }) => {
                let open = &attr_inner[start + 1 + "value".len()..tag_end - 1];
                if tag_has_duplicate_attr(open) || !tag_attr_names(open).is_empty() {
                    return Err(malformed(format!(
                        "unexpected {subject} response for {target_project}: malformed <value> element"
                    )));
                }
                values.push(if self_closing {
                    ""
                } else {
                    &attr_inner[tag_end..close_start]
                });
            }
            _ => {
                return Err(malformed(format!(
                    "unexpected {subject} response for {target_project}: <attribute> carries content besides its <value>"
                )));
            }
        }
    }
    let value = match values.as_slice() {
        [value] => {
            // Pure text only, judged on the raw inner: any
            // literal `<` is markup (element, comment, CDATA,
            // PI) or malformed text, and taken raw it would
            // pollute the first `OSRT:Config` INI key into an
            // unknown key, leaving the allowing defaults
            // standing. Entity-escaped text carries no literal
            // `<` and reads as text below.
            if value.contains('<') {
                return Err(malformed(format!(
                    "unexpected {subject} response for {target_project}: <value> carries markup, not text"
                )));
            }
            xml_unescape(value)
        }
        [] => {
            return Err(malformed(format!(
                "unexpected {subject} response for {target_project}: attribute carries no value"
            )));
        }
        _ => {
            return Err(malformed(format!(
                "unexpected {subject} response for {target_project}: duplicate <value> in <attribute>"
            )));
        }
    };
    if xml_content_blank(&value) {
        return Err(malformed(format!(
            "unexpected {subject} response for {target_project}: attribute carries no value"
        )));
    }
    Ok(Some(value))
}

/// True when `err` is the attribute read's missing-type 404:
/// the instance records no attribute type of this name, so no
/// project on it can carry the attribute and its absence is
/// proven, exactly as the empty `<attributes/>` answer proves
/// it for one project. The transport carries the server's
/// `<summary>` in the error context; any other 404 — an
/// unknown project above all — carries a different diagnosis
/// and must fail closed, never read as an absent attribute.
pub(crate) fn attribute_type_missing(err: &GeectlError, subject: &str) -> bool {
    err.status() == Some(404)
        && err
            .context
            .contains(&format!("Attribute Type {subject} does not exist"))
}

/// The package names a packagelist file lists: the `name`
/// attribute of each direct `<package>` child of the root, as
/// upstream's `findall('package')` reads them. A `<package>`
/// without a name, a duplicate attribute, or malformed XML is an
/// error — a list that cannot be read must never read as empty.
fn parse_packagelist(body: &str, subject: &str) -> Result<Vec<String>, GeectlError> {
    use quick_xml::events::Event;

    let bad = |what: String| malformed(format!("unexpected SLFO packagelist {subject}: {what}"));
    let mut reader = quick_xml::Reader::from_str(body);
    reader.config_mut().check_end_names = true;
    let mut names = Vec::new();
    let mut depth = 0usize;
    let mut root_seen = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) => {
                depth += 1;
                if depth == 1 {
                    if root_seen {
                        return Err(bad("more than one root element".to_string()));
                    }
                    root_seen = true;
                } else if depth == 2 && start.name().as_ref() == "package" {
                    names.push(packagelist_package_name(&start, subject)?);
                }
            }
            Ok(Event::Empty(start)) => {
                if depth == 0 {
                    if root_seen {
                        return Err(bad("more than one root element".to_string()));
                    }
                    root_seen = true;
                } else if depth == 1 && start.name().as_ref() == "package" {
                    names.push(packagelist_package_name(&start, subject)?);
                }
            }
            Ok(Event::End(_)) => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| bad("close tag without an open element".to_string()))?;
            }
            Ok(Event::Text(text)) => {
                if depth == 0
                    && !text
                        .as_ref()
                        .chars()
                        .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
                {
                    return Err(bad("text outside the root element".to_string()));
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => return Err(bad(format!("malformed XML: {err}"))),
        }
    }
    if !root_seen {
        return Err(bad("no root element".to_string()));
    }
    if depth != 0 {
        return Err(bad("unterminated root element".to_string()));
    }
    Ok(names)
}

/// The `name` attribute of one packagelist `<package>` element.
fn packagelist_package_name(
    start: &quick_xml::events::BytesStart<'_>,
    subject: &str,
) -> Result<String, GeectlError> {
    let bad = |what: String| malformed(format!("unexpected SLFO packagelist {subject}: {what}"));
    let mut name: Option<String> = None;
    for attr in start.attributes() {
        let attr = attr.map_err(|err| bad(format!("bad attribute on <package>: {err}")))?;
        if attr.key.as_ref() == "name" {
            if name.is_some() {
                return Err(bad("duplicate name attribute on <package>".to_string()));
            }
            let value = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|err| bad(format!("bad name value on <package>: {err}")))?
                .into_owned();
            name = Some(value);
        }
    }
    match name {
        Some(name) if !name.trim().is_empty() => Ok(name),
        _ => Err(bad("<package> without a name".to_string())),
    }
}

impl ObsClient<'_> {
    /// The SLE routing config of `target_project`, from its
    /// `OSRT:Config` attribute read authenticated (`GET
    /// /source/<target>/_attribute/OSRT:Config`). A target
    /// recording no config answers the empty `<attributes/>`
    /// document and the release-tools defaults stand, as they
    /// do on an instance with no `OSRT:Config` attribute type
    /// at all; any other 404 is an unknown project and, like
    /// any other failure or a malformed config, is an error —
    /// never the defaults. A
    /// successful parse, empty-config defaults included, is
    /// memoized per target for this client's lifetime: every
    /// consultation sees the same config, and a long-lived
    /// consumer picks up a changed config only by rebuilding
    /// the client.
    pub fn sle_routing_config(
        &self,
        target_project: &str,
    ) -> Result<SleRoutingConfig, GeectlError> {
        validate_obs_names(&[("project", target_project)])?;
        // The lock is held across the read so concurrent first
        // consultations cannot observe different configs.
        let mut memo = self
            .routing_config_memo
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(config) = memo.get(target_project) {
            return Ok(config.clone());
        }
        let url = build_url(
            &self.base,
            &["source", target_project, "_attribute", "OSRT:Config"],
            &[],
        );
        let body = match self.http.get_with(&url, &self.credentials) {
            Ok(body) => parse_project_attribute(&body, target_project, "OSRT", "Config")?,
            Err(err) if attribute_type_missing(&err, "OSRT:Config") => None,
            Err(err) => return Err(err),
        };
        let config = routing_config(body.as_deref(), target_project)?;
        memo.insert(target_project.to_string(), config.clone());
        Ok(config)
    }

    /// Whether `package` submitted to `target_project` would be
    /// declined as SLE-base or SLFO, mirroring check_source: the
    /// config is read first, then an allowing config — or a meta
    /// (`00*`/`_*`) or `patchinfo.*` package, accepted before
    /// the SLE block upstream — answers `NotSle` with no further
    /// reads, then the SLE project existence check, then the
    /// SLFO packagelist. Every read is authenticated; a failure
    /// anywhere is an error, never `NotSle`.
    pub fn sle_membership(
        &self,
        target_project: &str,
        package: &str,
    ) -> Result<SleMembership, GeectlError> {
        validate_project_package(target_project, package)?;
        let config = self.sle_routing_config(target_project)?;
        if config.allow_source_in_sle || accepted_before_sle_block(package) {
            return Ok(SleMembership {
                config,
                kind: SleMembershipKind::NotSle,
            });
        }
        if let Some(sle_project) = &config.sle_project {
            // Entity existence, as upstream: the package meta
            // read's status decides, a 404 is absence, anything
            // else is an error.
            let url = build_url(&self.base, &["source", sle_project, package, "_meta"], &[]);
            match self.http.get_with(&url, &self.credentials) {
                Ok(_) => {
                    return Ok(SleMembership {
                        kind: SleMembershipKind::SleBase {
                            sle_project: sle_project.clone(),
                        },
                        config,
                    });
                }
                Err(err) if err.status() == Some(404) => {}
                Err(err) => return Err(err),
            }
        }
        if let Some(file) = &config.slfo_packagelist_file
            && !config.pseudometa_package.is_empty()
        {
            let subject = format!(
                "{}/{}/{}",
                config.pseudometa_project, config.pseudometa_package, file
            );
            let body = self.cat_expanded(
                &config.pseudometa_project,
                &config.pseudometa_package,
                file,
                None,
            )?;
            let listed = parse_packagelist(&body, &subject)?;
            if listed.iter().any(|name| name == package) {
                return Ok(SleMembership {
                    kind: SleMembershipKind::Slfo {
                        pseudometa_project: config.pseudometa_project.clone(),
                        pseudometa_package: config.pseudometa_package.clone(),
                        packagelist_file: file.clone(),
                    },
                    config,
                });
            }
        }
        Ok(SleMembership {
            config,
            kind: SleMembershipKind::NotSle,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    const CONFIG_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Leap:16.0/_attribute/OSRT:Config";

    fn config_body(ini: &str) -> String {
        format!(
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>{}</value></attribute></attributes>",
            crate::xml::xml_escape(ini)
        )
    }

    fn leap_config(ini: &str) -> FakeHttp {
        FakeHttp::new().with_get(CONFIG_URL, &config_body(ini))
    }

    #[test]
    fn no_config_attribute_reads_as_defaults() {
        // The server's no-config answer is the empty
        // `<attributes/>` document, not a 404.
        let http = FakeHttp::new().with_get(CONFIG_URL, "<attributes/>\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(membership.kind, SleMembershipKind::NotSle);
        assert!(membership.config.allow_source_in_sle);
        assert_eq!(membership.config.sle_project, None);
        assert_eq!(
            membership.config.pseudometa_project,
            "openSUSE:Leap:16.0:Staging"
        );
        assert_eq!(membership.config.pseudometa_package, "dashboard");
        // The attribute read is the only read, and authenticated.
        assert_eq!(http.get_calls(), vec![(CONFIG_URL.to_string(), true)]);
    }

    #[test]
    fn allowing_config_skips_further_reads() {
        let http = leap_config(
            "check-source-allow-source-in-sle = True\ncheck-source-sle-project = SUSE:SLE-16:GA\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(membership.kind, SleMembershipKind::NotSle);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn sle_base_when_package_exists_in_sle_project() {
        let http = leap_config(
            "check-source-allow-source-in-sle = False\ncheck-source-sle-project = SUSE:SLE-16:GA\n",
        )
        .with_get(
            "https://api.opensuse.org/source/SUSE:SLE-16:GA/foo/_meta",
            "<package name=\"foo\" project=\"SUSE:SLE-16:GA\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(
            membership.kind,
            SleMembershipKind::SleBase {
                sle_project: "SUSE:SLE-16:GA".to_string()
            }
        );
        assert_eq!(membership.kind.as_str(), "sle-base");
    }

    #[test]
    fn meta_and_patchinfo_packages_are_not_sle_without_further_reads() {
        // check_source accepts meta (00*/_*) and patchinfo.*
        // packages before the SLE block, so the leaf answers
        // NotSle for them even under a disallowing config whose
        // SLE project carries the same-named package and whose
        // packagelist lists it — after the config read, with no
        // entity or packagelist read. A regular package under
        // the same config is still SLE-base.
        let ini = "check-source-allow-source-in-sle = False\n\
                   check-source-sle-project = SUSE:SLE-16:GA\n\
                   check-source-slfo-packagelist-file = slfo-packagelist.xml\n";
        for package in ["00Meta", "_product", "patchinfo.foo"] {
            let http = leap_config(ini)
                .with_get(
                    &format!(
                        "https://api.opensuse.org/source/SUSE:SLE-16:GA/{package}/_meta"
                    ),
                    &format!(
                        "<package name=\"{package}\" project=\"SUSE:SLE-16:GA\"/>"
                    ),
                )
                .with_get_bytes(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Staging/dashboard/slfo-packagelist.xml?expand=1",
                    format!(
                        "<packagelist><package name=\"{package}\"/></packagelist>"
                    )
                    .as_bytes(),
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let membership = client
                .sle_membership("openSUSE:Leap:16.0", package)
                .unwrap();
            assert_eq!(membership.kind, SleMembershipKind::NotSle, "{package}");
            assert_eq!(
                http.get_calls(),
                vec![(CONFIG_URL.to_string(), true)],
                "{package}: config read only"
            );
        }
        let http = leap_config(ini).with_get(
            "https://api.opensuse.org/source/SUSE:SLE-16:GA/foo/_meta",
            "<package name=\"foo\" project=\"SUSE:SLE-16:GA\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(
            membership.kind,
            SleMembershipKind::SleBase {
                sle_project: "SUSE:SLE-16:GA".to_string()
            }
        );
    }

    #[test]
    fn slfo_when_listed_and_not_in_sle_project() {
        let http = leap_config(
            "check-source-allow-source-in-sle = false\n\
             check-source-sle-project = SUSE:SLE-16:GA\n\
             check-source-slfo-packagelist-file = slfo-packagelist.xml\n",
        )
        .with_get_error(
            "https://api.opensuse.org/source/SUSE:SLE-16:GA/foo/_meta",
            ErrorKind::NotFound,
        )
        .with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0:Staging/dashboard/slfo-packagelist.xml?expand=1",
            b"<packagelist><package name=\"bar\"/><package name=\"foo\"/></packagelist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(
            membership.kind,
            SleMembershipKind::Slfo {
                pseudometa_project: "openSUSE:Leap:16.0:Staging".to_string(),
                pseudometa_package: "dashboard".to_string(),
                packagelist_file: "slfo-packagelist.xml".to_string(),
            }
        );
        assert_eq!(membership.kind.as_str(), "slfo");
    }

    #[test]
    fn not_sle_when_absent_from_both() {
        let http = leap_config(
            "check-source-allow-source-in-sle = false\n\
             check-source-sle-project = SUSE:SLE-16:GA\n\
             check-source-slfo-packagelist-file = slfo-packagelist.xml\n",
        )
        .with_get_error(
            "https://api.opensuse.org/source/SUSE:SLE-16:GA/foo/_meta",
            ErrorKind::NotFound,
        )
        .with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0:Staging/dashboard/slfo-packagelist.xml?expand=1",
            b"<packagelist><package name=\"bar\"/></packagelist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(membership.kind, SleMembershipKind::NotSle);
        assert!(!membership.config.allow_source_in_sle);
    }

    #[test]
    fn malformed_config_is_an_error_never_not_sle() {
        for ini in [
            "check-source-allow-source-in-sle False\n",
            "check-source-allow-source-in-sle = False\ncheck-source-allow-source-in-sle = True\n",
            "check-source-sle-project = not a project\n",
            "check-source-slfo-packagelist-file = ../escape.xml\n",
            "pseudometa_package = a/b/c\n",
            "pseudometa_package = openSUSE:Leap:16.0:Staging/\n",
            "pseudometa_package = /dashboard\n",
            "pseudometa_package = /\n",
            "unrelated = %(missing)s\n",
        ] {
            let http = leap_config(ini);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .sle_membership("openSUSE:Leap:16.0", "foo")
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "ini: {ini:?}");
        }
    }

    #[test]
    fn malformed_attribute_document_is_an_error() {
        for body in [
            "<attributes><attribute namespace=\"OSRT\" name=\"Other\"><value>x</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"/></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>a</value><value>b</value></attribute></attributes>",
            // Junk text, a foreign element, or a nested
            // attribute in the root inner is not the empty
            // no-config answer: reading it as absent would
            // leave the allowing defaults standing.
            "<attributes>junk</attributes>",
            "<attributes><foo/></attributes>",
            "<attributes><wrap><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = False</value></attribute></wrap></attributes>",
            // The same beside a well-formed attribute, and
            // inside the attribute element itself.
            "<attributes>junk<attribute namespace=\"OSRT\" name=\"Config\"><value>x = y</value></attribute></attributes>",
            "<attributes><foo/><attribute namespace=\"OSRT\" name=\"Config\"><value>x = y</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>x = y</value>junk</attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>x = y</value><foo/></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><attribute namespace=\"OSRT\" name=\"Config\"><value>x = y</value></attribute></attribute></attributes>",
            "<attributes><![CDATA[junk]]></attributes>",
            "<attributes><?pi junk?></attributes>",
            // Markup inside <value> is not text: taken raw it
            // pollutes the first INI key, the disallowing key
            // reads as an unknown key, and the allowing
            // default stands with no error.
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value><value>check-source-allow-source-in-sle = False</value></value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value><foo/>check-source-allow-source-in-sle = False</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value><![CDATA[check-source-allow-source-in-sle = False]]></value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value><!--x-->check-source-allow-source-in-sle = False</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value><?pi x?>check-source-allow-source-in-sle = False</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>< check-source-allow-source-in-sle = False</value></attribute></attributes>",
            // A foreign attribute beside the matching one is
            // not the single-attribute answer this endpoint
            // gives, in either order.
            "<attributes><attribute namespace=\"OBS\" name=\"Other\"><value>x</value></attribute><attribute namespace=\"OSRT\" name=\"Config\"><value>x = y</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>x = y</value></attribute><attribute namespace=\"OBS\" name=\"Other\"><value>x</value></attribute></attributes>",
            // Unknown attributes on the root, the attribute,
            // or its value are unmodeled content, never
            // silently ignored beside the judged value.
            "<attributes count=\"1\"><attribute namespace=\"OSRT\" name=\"Config\"><value>x = y</value></attribute></attributes>",
            "<attributes count=\"1\"/>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\" extra=\"1\"><value>x = y</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value extra=\"1\">x = y</value></attribute></attributes>",
            "not xml",
        ] {
            let http = FakeHttp::new().with_get(CONFIG_URL, body);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .sle_membership("openSUSE:Leap:16.0", "foo")
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "body: {body:?}");
        }
    }

    #[test]
    fn entity_escaped_markup_in_config_value_reads_as_text() {
        // The server escapes the INI text, so a `<` in a
        // config value arrives as `&lt;` and stays valid;
        // only literal markup inside <value> refuses.
        let http = leap_config("check-source-allow-source-in-sle = False\nunrelated = <foo>\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(membership.kind, SleMembershipKind::NotSle);
        assert!(!membership.config.allow_source_in_sle);
    }

    #[test]
    fn comment_only_attribute_document_reads_as_no_config() {
        // Whitespace and comments around nothing are still
        // the empty no-config answer; only real content
        // beside (or instead of) the attribute refuses.
        for body in [
            "<attributes>\n  <!-- no config -->\n</attributes>",
            "<attributes>  \n</attributes>",
        ] {
            let http = FakeHttp::new().with_get(CONFIG_URL, body);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
            assert_eq!(membership.kind, SleMembershipKind::NotSle, "body: {body:?}");
            assert!(membership.config.allow_source_in_sle, "body: {body:?}");
        }
    }

    #[test]
    fn missing_attribute_type_reads_as_defaults() {
        // An instance with no OSRT:Config attribute type at
        // all: no project on it can carry a config, so the
        // defaults stand exactly as for the empty answer.
        let http = FakeHttp::new().with_get_error_text(
            CONFIG_URL,
            ErrorKind::NotFound,
            "Attribute Type OSRT:Config does not exist",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(membership.kind, SleMembershipKind::NotSle);
        assert!(membership.config.allow_source_in_sle);
    }

    #[test]
    fn unknown_target_project_is_an_error_never_defaults() {
        // A 404 on the attribute read is an unknown project;
        // only the empty `<attributes/>` answer is no config.
        let http = FakeHttp::new().with_get_error(CONFIG_URL, ErrorKind::NotFound);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .sle_membership("openSUSE:Leap:16.0", "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn unreadable_packagelist_is_an_error_never_not_sle() {
        let ini = "check-source-allow-source-in-sle = false\n\
                   check-source-slfo-packagelist-file = slfo-packagelist.xml\n";
        let url = "https://api.opensuse.org/source/openSUSE:Leap:16.0:Staging/dashboard/slfo-packagelist.xml?expand=1";
        // Missing file.
        let http = leap_config(ini).with_get_bytes_error_sequence(url, &[ErrorKind::NotFound]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.sle_membership("openSUSE:Leap:16.0", "foo").is_err());
        // Malformed list, and a nameless package.
        for body in [
            &b"<packagelist><package/></packagelist>"[..],
            &b"<packagelist><package name=\"foo\"></packagelist>"[..],
            &b"plain text"[..],
        ] {
            let http = leap_config(ini).with_get_bytes(url, body);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .sle_membership("openSUSE:Leap:16.0", "foo")
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
        }
    }

    #[test]
    fn sle_existence_read_failure_is_an_error() {
        let http = leap_config(
            "check-source-allow-source-in-sle = false\ncheck-source-sle-project = SUSE:SLE-16:GA\n",
        )
        .with_get_error(
            "https://api.opensuse.org/source/SUSE:SLE-16:GA/foo/_meta",
            ErrorKind::AuthFailed,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .sle_membership("openSUSE:Leap:16.0", "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
    }

    #[test]
    fn config_keys_are_case_insensitive_and_interpolate() {
        let http = leap_config(
            "SLE-PROJECT-BASE = SUSE:SLE-16\n\
             Check-Source-Allow-Source-In-SLE: no\n\
             check-source-sle-project = %(sle-project-base)s:GA\n",
        )
        .with_get(
            "https://api.opensuse.org/source/SUSE:SLE-16:GA/foo/_meta",
            "<package name=\"foo\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(
            membership.config.sle_project.as_deref(),
            Some("SUSE:SLE-16:GA")
        );
        assert!(matches!(membership.kind, SleMembershipKind::SleBase { .. }));
    }

    #[test]
    fn pseudometa_defaults_and_override() {
        assert_eq!(
            default_pseudometa("openSUSE:Factory"),
            (
                "openSUSE:Factory:Staging".to_string(),
                "dashboard".to_string()
            )
        );
        assert_eq!(
            default_pseudometa("devel:tools"),
            ("devel:tools".to_string(), "00Meta".to_string())
        );
        let config = routing_config(
            Some("pseudometa_package = openSUSE:Leap:16.0:Staging/dashboard\n"),
            "openSUSE:Leap:16.0",
        )
        .unwrap();
        assert_eq!(config.pseudometa_project, "openSUSE:Leap:16.0:Staging");
        let config = routing_config(Some("pseudometa_package = 00Meta\n"), "devel:tools").unwrap();
        assert_eq!(config.pseudometa_project, "devel:tools");
        assert_eq!(config.pseudometa_package, "00Meta");
    }

    #[test]
    fn packagelist_reads_direct_children_only() {
        let names = parse_packagelist(
            "<packagelist><package name=\"foo\"/><group><package name=\"nested\"/></group></packagelist>",
            "subject",
        )
        .unwrap();
        assert_eq!(names, vec!["foo".to_string()]);
        assert!(
            parse_packagelist("<packagelist/>", "subject")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn blank_allow_value_declines_like_upstream_str2bool() {
        // Upstream layers the remote config over the defaults, so a
        // blank allow value overrides the default true and
        // str2bool('') is False: the SLE decline applies.
        let http = leap_config(
            "check-source-allow-source-in-sle =\ncheck-source-sle-project = SUSE:SLE-16:GA\n",
        )
        .with_get(
            "https://api.opensuse.org/source/SUSE:SLE-16:GA/foo/_meta",
            "<package name=\"foo\" project=\"SUSE:SLE-16:GA\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert!(!membership.config.allow_source_in_sle);
        assert!(matches!(membership.kind, SleMembershipKind::SleBase { .. }));
    }

    #[test]
    fn non_true_allow_values_read_as_false_not_an_error() {
        // str2bool is true only for yes/true/t/1 (any case); every
        // other value upstream reads as False, never an error.
        for value in ["on", "y", "maybe", "no", "false", "f", "0", ""] {
            let config = routing_config(
                Some(&format!(
                    "check-source-allow-source-in-sle = {value}\ncheck-source-sle-project = SUSE:SLE-16:GA\n"
                )),
                "openSUSE:Leap:16.0",
            )
            .unwrap();
            assert!(!config.allow_source_in_sle, "value: {value:?}");
        }
        for value in ["yes", "True", "TRUE", "t", "1"] {
            let config = routing_config(
                Some(&format!("check-source-allow-source-in-sle = {value}\n")),
                "openSUSE:Leap:16.0",
            )
            .unwrap();
            assert!(config.allow_source_in_sle, "value: {value:?}");
        }
        // Absent still defaults to true.
        let config = routing_config(Some(""), "openSUSE:Leap:16.0").unwrap();
        assert!(config.allow_source_in_sle);
    }

    #[test]
    fn blank_pseudometa_disables_the_slfo_read() {
        // A blank pseudometa_package overrides the staging/dashboard
        // default with '' upstream, disabling the SLFO read even
        // when a packagelist file is configured.
        let http = leap_config(
            "check-source-allow-source-in-sle = false\n\
             check-source-slfo-packagelist-file = slfo-packagelist.xml\n\
             pseudometa_package =\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert_eq!(membership.kind, SleMembershipKind::NotSle);
        assert_eq!(membership.config.pseudometa_project, "openSUSE:Leap:16.0");
        assert_eq!(membership.config.pseudometa_package, "");
        // The config read is the only read: no packagelist fetch.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn blank_sle_project_and_packagelist_file_read_as_unset() {
        let config = routing_config(
            Some(
                "check-source-allow-source-in-sle = false\n\
                 check-source-sle-project =\n\
                 check-source-slfo-packagelist-file =\n",
            ),
            "openSUSE:Leap:16.0",
        )
        .unwrap();
        assert_eq!(config.sle_project, None);
        assert_eq!(config.slfo_packagelist_file, None);
    }

    #[test]
    fn indented_config_keys_parse_like_configparser() {
        // A human-edited attribute may indent every key line;
        // ConfigParser accepts that, and a deeper-indented line
        // still continues the previous value.
        let http = leap_config(
            "  check-source-allow-source-in-sle = False\n  check-source-sle-project = SUSE:SLE-16:GA\n",
        )
        .with_get(
            "https://api.opensuse.org/source/SUSE:SLE-16:GA/foo/_meta",
            "<package name=\"foo\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client.sle_membership("openSUSE:Leap:16.0", "foo").unwrap();
        assert!(matches!(membership.kind, SleMembershipKind::SleBase { .. }));
        let raw = parse_config_ini(
            "  key = first\n      continued\n  other = second\n",
            "openSUSE:Leap:16.0",
        )
        .unwrap();
        assert_eq!(raw["key"], "first\ncontinued");
        assert_eq!(raw["other"], "second");
        // An indented line at key level that is no key line is
        // malformed, as ConfigParser raises on it.
        assert!(parse_config_ini("  key = first\n  stray\n", "openSUSE:Leap:16.0").is_err());
    }

    #[test]
    fn arm_targets_default_to_their_arm_staging_dashboard() {
        assert_eq!(
            default_pseudometa("openSUSE:Factory:ARM"),
            (
                "openSUSE:Factory:ARM:Staging".to_string(),
                "dashboard".to_string()
            )
        );
        assert_eq!(
            default_pseudometa("openSUSE:Leap:16.0:ARM"),
            (
                "openSUSE:Leap:16.0:ARM:Staging".to_string(),
                "dashboard".to_string()
            )
        );
        // The SLFO read for a Leap ARM target goes to the ARM
        // staging dashboard, not 00Meta in the target itself.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0:ARM/_attribute/OSRT:Config",
                &config_body(
                    "check-source-allow-source-in-sle = false\ncheck-source-slfo-packagelist-file = slfo-packagelist.xml\n",
                ),
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0:ARM:Staging/dashboard/slfo-packagelist.xml?expand=1",
                b"<packagelist><package name=\"foo\"/></packagelist>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let membership = client
            .sle_membership("openSUSE:Leap:16.0:ARM", "foo")
            .unwrap();
        assert_eq!(
            membership.kind,
            SleMembershipKind::Slfo {
                pseudometa_project: "openSUSE:Leap:16.0:ARM:Staging".to_string(),
                pseudometa_package: "dashboard".to_string(),
                packagelist_file: "slfo-packagelist.xml".to_string(),
            }
        );
    }

    #[test]
    fn invalid_names_refuse_before_any_read() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .sle_membership("openSUSE:Leap:16.0", "a/b")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn routing_config_reads_required_maintainer_whitelist_and_enforce() {
        let config = routing_config(
            Some(
                "required-source-maintainer = leap-maintainers\n\
                 devel-whitelist = devel:tools server:monitoring\n\
                 devel-project-enforce = True\n",
            ),
            "openSUSE:Leap:16.0",
        )
        .unwrap();
        assert_eq!(
            config.required_source_maintainer.as_deref(),
            Some("leap-maintainers")
        );
        assert_eq!(config.devel_whitelist, ["devel:tools", "server:monitoring"]);
        assert!(config.devel_project_enforce);
    }

    #[test]
    fn routing_config_factory_defaults_and_blank_overrides() {
        let config = routing_config(None, "openSUSE:Factory").unwrap();
        assert_eq!(
            config.required_source_maintainer.as_deref(),
            Some("factory-maintainers")
        );
        assert!(config.devel_project_enforce);
        let config = routing_config(
            Some("required-source-maintainer =\ndevel-project-enforce = False\n"),
            "openSUSE:Factory",
        )
        .unwrap();
        assert_eq!(config.required_source_maintainer, None);
        assert!(!config.devel_project_enforce);
        let config = routing_config(None, "openSUSE:Leap:16.0").unwrap();
        assert_eq!(config.required_source_maintainer, None);
        assert!(!config.devel_project_enforce);
    }

    #[test]
    fn routing_config_refuses_bad_group_and_whitelist_names() {
        assert!(
            routing_config(
                Some("required-source-maintainer = not/a/group\n"),
                "openSUSE:Leap:16.0"
            )
            .is_err()
        );
        assert!(
            routing_config(
                Some("devel-whitelist = not/a/project\n"),
                "openSUSE:Factory"
            )
            .is_err()
        );
    }
}
