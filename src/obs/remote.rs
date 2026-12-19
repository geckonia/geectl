use super::AddChannelsOptions;
use super::AddContainersOptions;
use super::AggregateOptions;
use super::BuildFlag;
use super::CommitFileEntry;
use super::CommitFilelistOptions;
use super::CommitFilelistResponse;
use super::CreatePackageOptions;
use super::CreateTokenOptions;
use super::CreatedToken;
use super::DeletePackageOptions;
use super::DeleteProjectOptions;
use super::DevelGuardBypass;
use super::DevelRecord;
use super::DevelSource;
use super::DirectoryListing;
use super::DownloadMaster;
use super::DryRun;
use super::ExpandedLink;
use super::ExpandedLinkLevel;
use super::FilePatch;
use super::FilePatchStatus;
use super::HistoryEntry;
use super::NamedRole;
use super::ObsClient;
use super::Owner;
use super::PackageDiff;
use super::PackageDiffStatus;
use super::PackageMatch;
use super::PackageMeta;
use super::Person;
use super::ProductVersion;
use super::ProjectMatch;
use super::ProjectMeta;
use super::PublishedBinary;
use super::ReleaseOptions;
use super::ReleaseTarget;
use super::Repository;
use super::RepositoryDownload;
use super::RevisionPatch;
use super::RevisionRange;
use super::RevisionSpec;
use super::ScmsyncProjectList;
use super::ServiceCode;
use super::ServiceState;
use super::SourceFile;
use super::TokenEntry;
use super::build::xml_attr;
use super::build::{has_blank_element, xml_split_element};
use super::build_link_meta;
use super::common::{
    malformed_xml_document, open_xml_document, parse_obsinfo_commit, parse_obsinfo_scmsync,
    validate_obs_names, validate_project_package,
};
use super::element_text;
use super::elements;
use super::filter_history;
use super::maintenance::{
    GuardRoute, refuse_delete_of_devel_package, refuse_devel_project_target,
    refuse_maintained_product_target,
};
use super::meta_envelope;
use super::meta_roles;
use super::parse_search_matches;
use super::parse_status_invoked;
use super::parse_status_ok;
use super::quoted_attr_value;
use super::request::{RequestState, xpath_string_literal};
use super::single_element_text;
use super::tag_attr;
use super::valid_attribute_name;
use super::valid_obs_filename;
use super::valid_obs_filename_for_delete;
use super::{FACTORY_PROJECT, SUPPORTED_PRODUCTS};
use crate::auth::{Credentials, OBS_CREDENTIALS_HINT};
use crate::debug::strip_terminal_controls;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::{valid_obs_login, valid_obs_name};
use crate::plan::{plan_bypass_suffix, truncate_plan_text};
use crate::spec::extract_spec_version;
use crate::text::decode_legacy_text;
use crate::text::has_suffix_ci;
use crate::url::build_url;
use crate::xml::XmlChild;
use crate::xml::XmlChildren;
use crate::xml::XmlDoc;
use crate::xml::find_attr;
use crate::xml::find_tag_end;
use crate::xml::scan_tag;
use crate::xml::strip_xml_misc_around_root;
use crate::xml::xml_attr_blank;
use crate::xml::xml_content_blank;
use crate::xml::xml_elements;
use crate::xml::xml_escape;
use crate::xml::xml_reject_stray_text;
use crate::xml::xml_unescape;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Releasing to an explicit target needs one source repository and
/// one target repository to be unambiguous, and a target repository
/// needs its target project: refuse the ambiguous combination
/// client-side instead of failing on the server.
fn validate_release_options(options: &ReleaseOptions) -> Result<(), GeectlError> {
    if options.target_repository.is_some() && options.target_project.is_none() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "releasing to a target repository needs a target project",
        ));
    }
    if options.target_project.is_some()
        && (options.repository.is_none() || options.target_repository.is_none())
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "releasing to a target project needs a repository and a target repository",
        ));
    }
    Ok(())
}

/// The option suffix for an aggregate plan line: the set options, in
/// the order they appear in [`AggregateOptions`], so a dry-run plan
/// reads what the aggregate would have done.
pub(crate) fn aggregate_option_suffix(options: &AggregateOptions) -> String {
    let mut flags: Vec<String> = Vec::new();
    if options.no_sources {
        flags.push("no sources".to_string());
    }
    if options.disable_publish {
        flags.push("publish disabled".to_string());
    }
    if options.force.bypasses() {
        flags.push("bypass-devel-guard".to_string());
    }
    if !options.repository_map.is_empty() {
        flags.push(format!(
            "{} repository mapping{}",
            options.repository_map.len(),
            if options.repository_map.len() == 1 {
                ""
            } else {
                "s"
            }
        ));
    }
    if flags.is_empty() {
        String::new()
    } else {
        format!(" ({})", flags.join(", "))
    }
}

/// Refuse mutually exclusive channel modes client-side instead
/// of failing on the server: osc raises the same combination.
fn validate_add_channels_options(options: &AddChannelsOptions) -> Result<(), GeectlError> {
    if options.enable_all && options.skip_disabled {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "channel modes enable-all and skip-disabled are mutually exclusive",
        ));
    }
    Ok(())
}

/// The option suffix for an add-channels plan line: the set mode,
/// so a dry-run plan reads what the addition would have done.
pub(crate) fn add_channels_option_suffix(options: &AddChannelsOptions) -> String {
    if options.enable_all {
        " (enable all)".to_string()
    } else if options.skip_disabled {
        " (skip disabled)".to_string()
    } else {
        String::new()
    }
}

/// The option suffix for a release plan line: the set options, so a
/// dry-run plan reads what the release would have done.
pub(crate) fn release_option_suffix(options: &ReleaseOptions) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(repository) = &options.repository {
        parts.push(format!("repository {repository}"));
    }
    if let Some(architecture) = &options.architecture {
        parts.push(format!("architecture {architecture}"));
    }
    if let Some(target_project) = &options.target_project {
        match &options.target_repository {
            Some(target_repository) => {
                parts.push(format!("to {target_project}/{target_repository}"));
            }
            None => parts.push(format!("to {target_project}")),
        }
    }
    if let Some(set_release) = &options.set_release {
        parts.push(format!("release tag {set_release}"));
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

/// A scmsync URL names the branch to sync in its fragment
/// (`https://example.com/user/repo#main`): refuse a value without
/// one — a scmsync with no branch names nothing to check out. The
/// server stores the value as an opaque string and does not validate
/// it, so this client-side check is the only guard.
fn validate_scmsync(scmsync: &str) -> Result<(), GeectlError> {
    let fragment = scmsync.split('#').nth(1);
    match fragment {
        Some(fragment) if !fragment.is_empty() => Ok(()),
        _ => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "scmsync must include a fragment with the branch name (e.g. https://example.com/user/repo#main)",
        )),
    }
}

/// Validate a delete message: the server records it as the delete
/// comment, so it must be a single line it can store — empty or
/// whitespace-only carries nothing, control characters (including
/// newlines) break the recorded comment, and a multi-KB message
/// risks a 400/414 on the query string.
fn validate_delete_message(message: &str) -> Result<(), GeectlError> {
    if message.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "delete message must not be empty",
        ));
    }
    if message.len() > 2048 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "delete message is longer than 2048 bytes",
        ));
    }
    if message.chars().any(char::is_control) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "delete message must not contain control characters",
        ));
    }
    Ok(())
}

/// The option suffix for a package-delete plan line: the set
/// options, so a dry-run plan reads what the delete would have
/// done. The message is truncated to its first 80 characters: the
/// plan is one line, and the full message rides the payload.
fn delete_package_option_suffix(
    options: &DeletePackageOptions,
    bypass: DevelGuardBypass,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if options.force {
        parts.push("force".to_string());
    }
    if bypass.bypasses() {
        parts.push("bypass-devel-guard".to_string());
    }
    if let Some(message) = &options.message {
        parts.push(format!("message {}", truncate_plan_text(message)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// The option suffix for a project-delete plan line: the set
/// options, so a dry-run plan reads what the delete would have
/// done. The comment is truncated to its first 80 characters, like
/// the package-delete message: the plan is one line, and the full
/// comment rides the payload.
fn delete_project_option_suffix(options: &DeleteProjectOptions) -> String {
    let mut parts: Vec<String> = Vec::new();
    if options.force {
        parts.push("force".to_string());
    }
    if let Some(comment) = &options.comment {
        parts.push(format!("comment {}", truncate_plan_text(comment)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// The message suffix for a lock/unlock plan line: the message,
/// truncated to its first 80 characters, like the delete message:
/// the plan is one line, and the full message rides the payload.
/// No message — none given, or an empty one — adds no suffix.
fn plan_message_suffix(message: Option<&str>) -> String {
    match message.filter(|message| !message.is_empty()) {
        Some(message) => format!(" (message {})", truncate_plan_text(message)),
        None => String::new(),
    }
}

/// The plan parts naming a creation's title and description,
/// each truncated to its first 80 characters like the delete
/// message: the plan is one line, and the full text rides the
/// payload. An empty title or description adds no part.
fn create_title_description_suffix(title: &str, description: &str) -> String {
    let mut suffix = String::new();
    if !title.is_empty() {
        suffix.push_str(&format!(" (title: {})", truncate_plan_text(title)));
    }
    if !description.is_empty() {
        suffix.push_str(&format!(
            " (description: {})",
            truncate_plan_text(description)
        ));
    }
    suffix
}

/// The option suffix for a package-creation plan line: the set
/// options, so a dry-run plan reads what the creation would have
/// done. The scmsync URL is sanitized: the plan line is printed to
/// stderr and rides the debug channel, so no credential in it may
/// leak.
fn create_package_option_suffix(options: &CreatePackageOptions) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(scmsync) = &options.scmsync {
        parts.push(format!(
            "scmsync {}",
            crate::url::sanitize_url_for_error(scmsync)
        ));
    }
    if options.force {
        parts.push("force".to_string());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// The dry-run plan line for a token creation: the operation,
/// the scoped package when there is one, the description when there
/// is one, and whether an SCM token rides along — never the value —
/// so a dry-run plan reads what the creation would have done.
fn create_token_plan(options: &CreateTokenOptions) -> String {
    let mut plan = format!("create {} token", options.operation.as_str());
    if let (Some(project), Some(package)) = (&options.project, &options.package) {
        plan.push_str(&format!(" for package {project}/{package}"));
    }
    if let Some(description) = options.description.as_deref().filter(|d| !d.is_empty()) {
        plan.push_str(&format!(" (description: {description})"));
    }
    if options
        .scm_token
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty())
    {
        plan.push_str(" (with SCM token)");
    }
    plan
}

/// The id and secret of a token just created: the `<data
/// name="token">` and `<data name="id">` entries of the server's
/// `<status code="ok">` body. Any other body — a non-ok status, a
/// missing entry, a non-numeric id — is a server error, never a
/// partial token.
fn parse_created_token(body: &str) -> Result<(u64, String), GeectlError> {
    let unexpected = || {
        GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS create-token response".to_string(),
        )
    };
    if !parse_status_ok(body) {
        return Err(unexpected());
    }
    let mut id = None;
    let mut token = None;
    for element in xml_elements(body, "data")? {
        let (tag, content) = xml_split_element(element, "data");
        match xml_attr(tag, "name").as_deref() {
            Some("id") => id = content.parse::<u64>().ok(),
            Some("token") => {
                let value = xml_unescape(content);
                if !value.is_empty() {
                    token = Some(value);
                }
            }
            _ => {}
        }
    }
    match (id, token) {
        (Some(id), Some(token)) => Ok((id, token)),
        _ => Err(unexpected()),
    }
}

/// The tokens of `GET /person/<login>/token`: the `<entry>` items
/// of the server's `<directory>`. An entry without an id, a
/// non-numeric id, a missing secret or kind, or an `enabled` other
/// than `true` or `false` is a server error, never a partial entry.
/// An empty description or `triggered_at` reads as absent, like a
/// missing attribute; the kind stays verbatim (see [`TokenEntry`]).
fn parse_token_list(body: &str) -> Result<Vec<TokenEntry>, GeectlError> {
    let unexpected = || {
        GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS token list response".to_string(),
        )
    };
    let mut tokens = Vec::new();
    for element in xml_elements(body, "entry")? {
        let (tag, _) = xml_split_element(element, "entry");
        let attr = |name: &str| xml_attr(tag, name);
        let id = attr("id")
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(unexpected)?;
        let token = attr("string")
            .filter(|value| !value.is_empty())
            .ok_or_else(unexpected)?;
        let kind = attr("kind")
            .filter(|value| !value.is_empty())
            .ok_or_else(unexpected)?;
        let enabled = match attr("enabled").as_deref() {
            Some("true") => true,
            Some("false") => false,
            _ => return Err(unexpected()),
        };
        // xml_attr already returns the unescaped value, so no
        // second decode here: a decoded value that still holds
        // entity-shaped text stays verbatim.
        let optional = |name: &str| attr(name).filter(|value| !value.is_empty());
        tokens.push(TokenEntry {
            id,
            token,
            kind,
            description: optional("description"),
            enabled,
            triggered_at: optional("triggered_at"),
            project: optional("project"),
            package: optional("package"),
        });
    }
    Ok(tokens)
}

/// A package's spec Version, as read from the server: the package
/// is absent for this caller, or present with a Version (or none,
/// when its spec carries no readable `Version:`). The two cases
/// stay apart so a caller can tell a first submission (absent
/// target) from a present package whose version cannot be verified.
///
/// Kept as the shared server-side version reader: its only
/// non-test caller was the old server-read downgrade guard, and
/// the registry validator reads versions from the effective
/// package file set instead, so the guard is gone and this
/// currently has no non-test caller.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum SpecVersion {
    /// No such package: the read 404'd, and the package is not
    /// merely hidden — with credentials the authenticated read
    /// 404s only on a genuinely absent package, and without them
    /// a hidden package reads as absent, the same fail-open the
    /// forward check's tree read uses. The downgrade guard treats
    /// that absence the same way: no version to compare against,
    /// so filing proceeds.
    Absent,
    /// The package exists but carries no spec file at all, so
    /// there is no `Version:` to read — distinct from a spec
    /// that exists without one.
    NoSpec,
    /// The package exists; its spec's `Version:`, or `None` when
    /// the spec carries none.
    Present(Option<String>),
}

/// A package's `<linkinfo>` from an OBS directory listing: the link
/// target, the revisions the link was expanded at, and the expansion
/// error when the link is broken. All fields are optional: a
/// directory without a link carries no linkinfo at all, and a
/// working link carries no error.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LinkInfo {
    /// The project the link points at.
    pub project: Option<String>,
    /// The package the link points at.
    pub package: Option<String>,
    /// The link target's srcmd5 at this expansion.
    pub srcmd5: Option<String>,
    /// The target revision the link is based at (the link's baserev).
    pub baserev: Option<String>,
    /// The linked package's expanded srcmd5.
    pub xsrcmd5: Option<String>,
    /// The unexpanded srcmd5 the link was expanded from: the
    /// revision an `expand=1&rev=<srcmd5>` read binds to.
    pub lsrcmd5: Option<String>,
    /// The linked package's srcmd5 at the last revision where the
    /// link expanded, when the server was asked for it.
    pub lastworking: Option<String>,
    /// The expansion error when the link is broken; absent when the
    /// link expands.
    pub error: Option<String>,
}

/// Read the `<linkinfo>` element from an OBS directory listing.
/// None when the listing carries no linkinfo (the package is not a
/// link). An error when the body is not a `<directory>` document at
/// all — a truncated 200 body must not read as "not a link". An
/// `xsrcmd5` that is not exactly 32 hex digits is malformed too. The
/// attributes are read from the open tag only, so a linkinfo with
/// `<linked>` children still parses.
pub(crate) fn parse_linkinfo(body: &str) -> Result<Option<LinkInfo>, GeectlError> {
    let malformed = || malformed_xml_document(body, "directory", "directory");
    let doc = open_xml_document(body, "directory", "directory")?;
    let Some(inner) = doc.inner else {
        // Self-closing `<directory .../>`: no children, no linkinfo.
        return Ok(None);
    };
    let mut rest = inner;
    while let Some(pos) = rest.find("<linkinfo") {
        let after_tag = &rest[pos + "<linkinfo".len()..];
        let Some(first) = after_tag.chars().next() else {
            return Err(malformed());
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        // The tag end is scanned quote-aware: a `>` inside an
        // attribute value (the free-form `error` text) must not end
        // the tag, or a broken link would read as unbroken.
        let Some((end, _)) = scan_tag(rest, pos) else {
            return Err(malformed());
        };
        let tag = &rest[pos..end];
        let mut info = LinkInfo::default();
        if let Some(value) = find_attr(tag, "project") {
            info.project = Some(value);
        }
        if let Some(value) = find_attr(tag, "package") {
            info.package = Some(value);
        }
        if let Some(value) = find_attr(tag, "srcmd5") {
            // The md5 is a checksum, not free text: a value that
            // is not exactly 32 hex digits is malformed, not a
            // value to carry.
            if !is_md5(&value) {
                return Err(malformed());
            }
            info.srcmd5 = Some(value);
        }
        if let Some(value) = find_attr(tag, "baserev") {
            // The baserev is an md5, like the srcmd5: a value that
            // is not exactly 32 hex digits is malformed, not a
            // value to carry.
            if !is_md5(&value) {
                return Err(malformed());
            }
            info.baserev = Some(value);
        }
        if let Some(value) = find_attr(tag, "xsrcmd5") {
            // The md5 is a checksum, not free text: a value that
            // is not exactly 32 hex digits is malformed, not a
            // value to carry.
            if !is_md5(&value) {
                return Err(malformed());
            }
            info.xsrcmd5 = Some(value);
        }
        if let Some(value) = find_attr(tag, "lastworking") {
            // The lastworking revision is an md5: a value that is
            // not exactly 32 hex digits is malformed, not a
            // revision to fetch.
            if !is_md5(&value) {
                return Err(malformed());
            }
            info.lastworking = Some(value);
        }
        if let Some(value) = find_attr(tag, "lsrcmd5") {
            // The lsrcmd5 is a checksum, like the xsrcmd5: a
            // value that is not exactly 32 hex digits is
            // malformed, not a revision to bind to.
            if !is_md5(&value) {
                return Err(malformed());
            }
            info.lsrcmd5 = Some(value);
        }
        if let Some(value) = find_attr(tag, "error") {
            info.error = Some(value);
        }
        return Ok(Some(info));
    }
    Ok(None)
}

/// The link-chain depth cap: `depth` counts the links followed
/// so far, and every expansion site refuses with `>=` against this
/// value — a chain of five links expands, the sixth is refused as a
/// likely cycle.
pub(crate) const MAX_LINK_DEPTH: usize = 5;

/// Without the scmsync internals: their content moves while the sources stay at the same commit.
pub(crate) fn expanded_files(listing: &DirectoryListing) -> BTreeSet<(String, Option<String>)> {
    listing
        .entries
        .iter()
        .filter(|entry| !ObsClient::is_scmsync_internal_file(&entry.name))
        .map(|entry| (entry.name.clone(), entry.md5.clone()))
        .collect()
}

/// A missing md5 is not equality: two listings sharing only names may still differ in content.
pub(crate) fn expanded_files_match(
    head: &BTreeSet<(String, Option<String>)>,
    pinned: &BTreeSet<(String, Option<String>)>,
) -> bool {
    head == pinned && head.iter().all(|(_, md5)| md5.is_some())
}

/// A missing md5 proves nothing on its own.
pub(crate) fn expanded_files_certainly_differ(
    head: &BTreeSet<(String, Option<String>)>,
    pinned: &BTreeSet<(String, Option<String>)>,
) -> bool {
    let head_by_name: BTreeMap<&str, &Option<String>> = head
        .iter()
        .map(|(name, md5)| (name.as_str(), md5))
        .collect();
    let pinned_by_name: BTreeMap<&str, &Option<String>> = pinned
        .iter()
        .map(|(name, md5)| (name.as_str(), md5))
        .collect();
    if head_by_name.keys().collect::<BTreeSet<_>>()
        != pinned_by_name.keys().collect::<BTreeSet<_>>()
    {
        return true;
    }
    head_by_name.iter().any(|(name, md5)| {
        md5.is_some()
            && pinned_by_name
                .get(name)
                .is_some_and(|pinned_md5| pinned_md5.is_some() && pinned_md5 != md5)
    })
}

/// A name added or removed is a certain change, not uncertainty.
pub(crate) fn expanded_files_uncertain(
    head: &BTreeSet<(String, Option<String>)>,
    pinned: &BTreeSet<(String, Option<String>)>,
) -> bool {
    let head_names: BTreeSet<&str> = head.iter().map(|(name, _)| name.as_str()).collect();
    let pinned_names: BTreeSet<&str> = pinned.iter().map(|(name, _)| name.as_str()).collect();
    head_names == pinned_names
        && head
            .iter()
            .chain(pinned.iter())
            .any(|(_, md5)| md5.is_none())
}

type RawLinkFiles = (BTreeMap<String, LinkFile>, Option<LinkRef>);

/// One file as the link merge carries it: the md5 the merge
/// compares, and the size the listing carries for it. The merge
/// picks the winning file's entry whole, so the winner's size
/// rides along with its md5; a listing without a size leaves it
/// absent rather than a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkFile {
    /// md5 of the file content, when the listing carries one.
    pub(crate) md5: Option<String>,
    /// File size in bytes, when the listing carries it.
    pub(crate) size: Option<u64>,
}

/// The md5s of a merge map, for the per-level listings: levels
/// record md5s only, like the listing the merge is computed from.
fn link_file_md5s(files: &BTreeMap<String, LinkFile>) -> BTreeMap<String, Option<String>> {
    files
        .iter()
        .map(|(name, file)| (name.clone(), file.md5.clone()))
        .collect()
}

/// A `_link`'s coordinates; the shared target_rev pin rules every target read.
#[derive(Debug)]
pub(crate) struct LinkRef {
    /// The project the link points at.
    pub(crate) project: String,
    /// The package the link points at.
    pub(crate) package: String,
    /// The revision the link pins, when it names one.
    pub(crate) rev: Option<RevisionSpec>,
    /// The baserev the link pins its target at, when it carries
    /// one: the branch's base for a branch link, the plain link's
    /// pin otherwise.
    pub(crate) baserev: Option<RevisionSpec>,
    /// Whether the link carries a `<branch/>` patch.
    pub(crate) branch: bool,
}

impl LinkRef {
    /// The pin every target read uses: a plain link's baserev when it carries one, else its rev; a branch link reads at its rev and merges three ways against the baserev.
    pub(crate) fn target_rev(&self) -> (Option<&RevisionSpec>, &'static str) {
        if self.branch {
            (self.rev.as_ref(), "rev")
        } else if let Some(baserev) = self.baserev.as_ref() {
            (Some(baserev), "baserev")
        } else {
            (self.rev.as_ref(), "rev")
        }
    }
}

/// Only a `<link>` root is a link, and a link naming neither project nor
/// package is unreadable — never a self-link that burns the chain depth.
pub(crate) fn parse_link(
    text: &str,
    default_project: &str,
    default_package: &str,
) -> Result<LinkRef, GeectlError> {
    let (project, package) = parse_link_coords(text, default_project, default_package)?;
    let doc = XmlDoc::parse(strip_xml_misc_around_root(text))?;
    let rev = match doc.root_attr("rev").filter(|value| !value.is_empty()) {
        Some(rev) => Some(parse_link_rev(
            &rev,
            "rev",
            default_project,
            default_package,
        )?),
        None => None,
    };
    let branch = match doc.child("patches") {
        Some(patches) => XmlDoc::parse(&patches)?.child_names().contains(&"branch"),
        None => false,
    };
    let baserev = match doc.root_attr("baserev").filter(|value| !value.is_empty()) {
        Some(baserev) => Some(parse_link_rev(
            &baserev,
            "baserev",
            default_project,
            default_package,
        )?),
        None => None,
    };
    Ok(LinkRef {
        project,
        package,
        rev,
        baserev,
        branch,
    })
}

/// Only a `_link`'s target coordinates: the project and package it
/// points at. The pin is never parsed, so an unparsable `rev` or
/// `baserev` cannot fail a caller that only needs the coordinates.
pub(crate) fn parse_link_coords(
    text: &str,
    default_project: &str,
    default_package: &str,
) -> Result<(String, String), GeectlError> {
    let doc = XmlDoc::parse(strip_xml_misc_around_root(text))?;
    if doc.root_name() != "link" {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unreadable _link in {default_project}/{default_package}: the root element is <{}>, not <link>",
                doc.root_name()
            ),
        ));
    }
    let project_attr = doc.root_attr("project").filter(|value| !value.is_empty());
    let package_attr = doc.root_attr("package").filter(|value| !value.is_empty());
    if project_attr.is_none() && package_attr.is_none() {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unreadable _link in {default_project}/{default_package}: the link names neither a project nor a package"
            ),
        ));
    }
    Ok((
        project_attr.unwrap_or_else(|| default_project.to_string()),
        package_attr.unwrap_or_else(|| default_package.to_string()),
    ))
}

/// A bad revision is a server error: the `_link` comes from the server's packages, not the caller.
fn parse_link_rev(
    value: &str,
    attr: &str,
    project: &str,
    package: &str,
) -> Result<RevisionSpec, GeectlError> {
    let spec = RevisionSpec::parse(value).map_err(|err| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "the _link {attr} {value:?} of {project}/{package} is not an OBS revision number or srcmd5: {err}"
            ),
        )
    })?;
    match spec {
        RevisionSpec::Sha(_) => Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "the _link {attr} {value:?} of {project}/{package} is not an OBS revision number or srcmd5: a git SHA is not an OBS revision"
            ),
        )),
        pin => Ok(pin),
    }
}

/// The `rev`, `vrev`, and `srcmd5` attributes of an OBS directory
/// listing's root element, each None when the attribute is absent.
pub(crate) type DirectoryRev = (Option<String>, Option<String>, Option<String>);

/// The `rev`, `vrev`, and `srcmd5` attributes of an OBS directory
/// listing's root element. An error when the body is not a
/// `<directory>` document at all; None values when the attributes
/// are absent. A truncated body (no closing tag) is an error, not
/// an empty revision. The `srcmd5` is the expanded content's md5:
/// for an expanded fetch it is the revision to pin, where `rev`
/// is only the revision number.
pub(crate) fn parse_directory_rev(body: &str) -> Result<DirectoryRev, GeectlError> {
    let malformed = || malformed_xml_document(body, "directory", "directory");
    let doc = open_xml_document(body, "directory", "directory")?;
    let tag = doc.open_tag;
    let rev = find_attr(tag, "rev");
    let vrev = find_attr(tag, "vrev");
    // The srcmd5 is a checksum, not free text: a value that is
    // not exactly 32 hex digits is malformed, not a revision to
    // pin the working-copy base at.
    let srcmd5 = match find_attr(tag, "srcmd5") {
        Some(value) if is_md5(&value) => Some(value),
        Some(_) => return Err(malformed()),
        None => None,
    };
    Ok((rev, vrev, srcmd5))
}

/// The package names in an OBS project directory listing: the
/// `name` of every `<entry>`. An error when the body is not a
/// `<directory>` document, or when an entry carries no name.
pub(crate) fn parse_package_names(body: &str) -> Result<Vec<String>, GeectlError> {
    let malformed = || malformed_xml_document(body, "directory", "directory");
    let doc = open_xml_document(body, "directory", "directory")?;
    let Some(inner) = doc.inner else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    let mut rest = inner;
    while let Some(pos) = rest.find("<entry") {
        let after_tag = &rest[pos + "<entry".len()..];
        let Some(first) = after_tag.chars().next() else {
            return Err(malformed());
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        let Some(end) = find_tag_end(after_tag) else {
            return Err(malformed());
        };
        let tag = &after_tag[..end];
        let Some(name) = find_attr(tag, "name") else {
            return Err(malformed());
        };
        names.push(name);
        rest = &after_tag[end..];
    }
    Ok(names)
}

pub(crate) fn parse_revision(body: &str) -> Option<u64> {
    let pos = body.find("<revision")?;
    let after_tag = &body[pos + "<revision".len()..];
    // The tag name must end here: `<revisions>` is not a revision
    // element. The next character is whitespace, `/`, or `>`.
    let first = after_tag.chars().next()?;
    if !(first.is_whitespace() || first == '/' || first == '>') {
        return None;
    }
    // The revision number is the `rev` attribute of this element, not
    // text after it — and it must be the `rev` attribute, not a longer
    // name that ends in it (`vrev="3"` is not `rev`).
    let end = find_tag_end(after_tag)?;
    let element = &after_tag[..end];
    let mut rest = element;
    while let Some(pos) = rest.find("rev=") {
        if pos > 0 && !rest.as_bytes()[pos - 1].is_ascii_whitespace() {
            rest = &rest[pos + "rev=".len()..];
            continue;
        }
        let after_eq = &rest[pos + "rev=".len()..];
        let quote = after_eq.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let close = after_eq[1..].find(quote)?;
        let value = &after_eq[1..1 + close];
        let number: u64 = value.parse().ok()?;
        if number == 0 {
            return None;
        }
        return Some(number);
    }
    None
}

/// Whether the body is a staged-upload answer: a `<revision>` element
/// whose `rev` attribute is the literal `repository`. Any other body
/// (a numbered revision, a status document) is not a staged answer.
fn staged_revision_ok(body: &str) -> bool {
    let Some(pos) = body.find("<revision") else {
        return false;
    };
    let after_tag = &body[pos + "<revision".len()..];
    let Some(first) = after_tag.chars().next() else {
        return false;
    };
    if !(first.is_whitespace() || first == '/' || first == '>') {
        return false;
    }
    let Some(end) = find_tag_end(after_tag) else {
        return false;
    };
    tag_attr(&after_tag[..end], "rev").as_deref() == Some("repository")
}

/// The first `<serviceinfo ...>` open tag in a directory body:
/// the open tag's element text (up to the closing `>`) and the body
/// after it. The tag name must end at whitespace, `/`, or `>` — a
/// `<serviceinformation>` element is not a serviceinfo element — and
/// an unterminated tag is malformed, not skippable. `None` when the
/// body carries no serviceinfo element. One finder for both
/// `<serviceinfo>` readers (the listing and the commit-filelist
/// answer), so the boundary rule and the unterminated-tag rule live
/// once.
struct ServiceinfoTag<'a> {
    element: &'a str,
    after_open: &'a str,
}

fn find_serviceinfo<'a>(
    body: &'a str,
    malformed: &impl Fn() -> GeectlError,
) -> Result<Option<ServiceinfoTag<'a>>, GeectlError> {
    let mut rest = body;
    while let Some(pos) = rest.find("<serviceinfo") {
        let after_tag = &rest[pos + "<serviceinfo".len()..];
        let Some(first) = after_tag.chars().next() else {
            return Err(malformed());
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        // The open tag ends at the first `>` outside a quoted
        // attribute value: an unterminated serviceinfo is a malformed
        // body, not a skippable element.
        let Some(end) = find_tag_end(after_tag) else {
            return Err(malformed());
        };
        return Ok(Some(ServiceinfoTag {
            element: &after_tag[..end],
            after_open: &after_tag[end + 1..],
        }));
    }
    Ok(None)
}

/// Read the `code` of a `<serviceinfo>` open tag as a `ServiceCode`.
/// An absent or unknown code is malformed, not a state to guess at:
/// the commit path must not refresh the base mid-run on a code it
/// does not know, and the listing read must not present one either.
/// One code reader for both `<serviceinfo>` readers, so the
/// running/failed/succeeded set lives once.
fn serviceinfo_code(
    element: &str,
    malformed: &impl Fn() -> GeectlError,
) -> Result<ServiceCode, GeectlError> {
    match tag_attr(element, "code").as_deref() {
        Some("running") => Ok(ServiceCode::Running),
        Some("failed") => Ok(ServiceCode::Failed),
        Some("succeeded") => Ok(ServiceCode::Succeeded),
        _ => Err(malformed()),
    }
}

/// Parse a `commitfilelist` answer (`<directory>` with `<entry name
/// md5 hash .../>` children and an optional `<serviceinfo
/// code="running">`). The body must be a `<directory>` document: a
/// body that is not one is an error, never an empty answer. The
/// `error` attribute names the shape: absent means the call
/// succeeded (final pass: `rev` carries the new revision);
/// `"missing"` means the listed entries are the files the server
/// does not have yet; any other value is a server error. Entries
/// carrying `hash="new"` are the sha256 challenge: the caller
/// resends the list with `hash="sha256:..."` on those entries. An
/// `<entry>` without a `name` attribute is malformed, not skippable.
fn parse_commitfilelist_response(body: &str) -> Result<CommitFilelistResponse, GeectlError> {
    let malformed = || malformed_xml_document(body, "directory", "commitfilelist");
    let doc = open_xml_document(body, "directory", "commitfilelist")?;
    let open_tag = doc.open_tag;
    let error = tag_attr(open_tag, "error");
    if let Some(error) = &error
        && error != "missing"
    {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected OBS commitfilelist response: unexpected 'error' attribute: {error:?}"
            ),
        ));
    }
    let rev = match tag_attr(open_tag, "rev") {
        Some(value) => Some(value.parse::<u64>().map_err(|_| malformed())?),
        None => None,
    };
    // The srcmd5 is the commit's new base: a value that is not
    // exactly 32 hex digits is malformed, not a base to record.
    let srcmd5 = match tag_attr(open_tag, "srcmd5").map(|value| xml_unescape(&value)) {
        Some(value) if is_md5(&value) => Some(value),
        Some(_) => return Err(malformed()),
        None => None,
    };
    let Some(inner) = doc.inner else {
        // Self-closing `<directory .../>`: no children, so no missing
        // files and no service state.
        return Ok(CommitFilelistResponse {
            rev,
            srcmd5,
            missing: Vec::new(),
            hash_challenge: Vec::new(),
            service_running: false,
        });
    };
    let mut missing = Vec::new();
    let mut hash_challenge = Vec::new();
    let mut rest = inner;
    while let Some(pos) = rest.find("<entry") {
        let after_tag = &rest[pos + "<entry".len()..];
        let Some(first) = after_tag.chars().next() else {
            return Err(malformed());
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            // Skip the whole first character, not one byte: a
            // multi-byte character (`<entryé`) would panic on a
            // byte-boundary slice.
            rest = &after_tag[first.len_utf8()..];
            continue;
        }
        let Some(end) = find_tag_end(after_tag) else {
            return Err(malformed());
        };
        let element = &after_tag[..end];
        let Some(name) = tag_attr(element, "name").map(|value| xml_unescape(&value)) else {
            return Err(malformed());
        };
        if tag_attr(element, "hash").as_deref() == Some("new") {
            hash_challenge.push(name.clone());
        }
        if error.as_deref() == Some("missing") {
            missing.push(name);
        }
        rest = &after_tag[end + 1..];
    }
    // A running server-side service run is reported on the answer's
    // `<serviceinfo>`: the caller polls the directory until it
    // settles before refreshing the base. The code reads through the
    // shared serviceinfo reader, so an unknown code is malformed
    // here exactly as in the listing read.
    let service_running = match find_serviceinfo(inner, &malformed)? {
        Some(tag) => serviceinfo_code(tag.element, &malformed)? == ServiceCode::Running,
        None => false,
    };
    Ok(CommitFilelistResponse {
        rev,
        srcmd5,
        missing,
        hash_challenge,
        service_running,
    })
}

/// A 32-hex-digit md5, the shape a checksum attribute must have:
/// anything else is malformed server data, not a checksum.
pub(crate) fn is_md5(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// Parse an OBS source directory listing (`<directory>...</directory>`
/// with `<entry name md5 size mtime .../>` children and an optional
/// `<linkinfo project package/>`). The body must be a `<directory>`
/// document: a body that is not one (empty, truncated, or some other
/// document) is an error, never an empty listing — a truncated 200
/// body must not read as "no files". An `<entry>` without a `name`
/// attribute, or with a `size`/`mtime` that is not a number, is a
/// malformed listing, not a skippable entry. An `<entry>` whose `md5`
/// is not exactly 32 hex digits is a malformed listing too, as is a
/// `<serviceinfo>` whose `xsrcmd5`/`lsrcmd5` is not exactly 32 hex
/// digits. Other children (`<devel
/// .../>` and the like) are ignored: this parser reads files and the
/// link target only.
pub(crate) fn parse_directory(body: &str) -> Result<DirectoryListing, GeectlError> {
    let malformed = || malformed_xml_document(body, "directory", "directory");
    let doc = open_xml_document(body, "directory", "directory")?;
    let open_tag = doc.open_tag;
    // The listing's srcmd5 pins the revision the entries belong to
    // (see the `srcmd5` field): read it off the opening tag once,
    // before the self-closing early return. The srcmd5 is a
    // checksum, not free text: a value that is not exactly 32 hex
    // digits is malformed, not a revision to download against.
    let srcmd5 = match tag_attr(open_tag, "srcmd5").map(|value| xml_unescape(&value)) {
        Some(value) if is_md5(&value) => Some(value),
        Some(_) => return Err(malformed()),
        None => None,
    };
    let Some(inner) = doc.inner else {
        // Self-closing `<directory .../>`: no children, so no files
        // and no service state.
        return Ok(DirectoryListing {
            entries: Vec::new(),
            linkinfo: None,
            link_error: None,
            serviceinfo: None,
            srcmd5,
        });
    };
    let mut entries = Vec::new();
    let mut rest = inner;
    while let Some(pos) = rest.find("<entry") {
        let after_tag = &rest[pos + "<entry".len()..];
        // The tag name must end here: `<entryname>` is not an entry
        // element. The next character is whitespace, `/`, or `>`.
        let Some(first) = after_tag.chars().next() else {
            return Err(malformed());
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        // The element ends at the first `>` outside a quoted attribute
        // value: a `>` inside a file name must not end the tag early.
        // An unterminated entry is a malformed listing, not a
        // skippable element.
        let Some(end) = find_tag_end(after_tag) else {
            return Err(malformed());
        };
        let element = &after_tag[..end];
        let name = tag_attr(element, "name").ok_or_else(malformed)?;
        let size = match tag_attr(element, "size") {
            Some(value) => Some(value.parse::<u64>().map_err(|_| malformed())?),
            None => None,
        };
        let mtime = match tag_attr(element, "mtime") {
            Some(value) => Some(value.parse::<u64>().map_err(|_| malformed())?),
            None => None,
        };
        // The md5 is a checksum, not free text: a value that is
        // not exactly 32 hex digits would reach the terminal
        // verbatim through the binary note and be presented as a
        // checksum, so it is malformed, not a value to carry.
        let md5 = match tag_attr(element, "md5").map(|value| xml_unescape(&value)) {
            Some(value) if is_md5(&value) => Some(value),
            Some(_) => return Err(malformed()),
            None => None,
        };
        entries.push(SourceFile {
            name: xml_unescape(&name),
            size,
            mtime,
            md5,
        });
        rest = &after_tag[end..];
    }
    let mut linkinfo = None;
    let mut link_error = None;
    let mut rest = inner;
    while let Some(pos) = rest.find("<linkinfo") {
        let after_tag = &rest[pos + "<linkinfo".len()..];
        let Some(first) = after_tag.chars().next() else {
            return Err(malformed());
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        // The tag end is scanned quote-aware: a `>` inside the
        // free-form error text must not end the tag, or a broken
        // link would read as unbroken.
        let Some(end) = find_tag_end(after_tag) else {
            return Err(malformed());
        };
        let element = &after_tag[..end];
        // A linkinfo can name its target and still carry an
        // expansion error, so the error rides its own field. A
        // linkinfo without a package points at the same package
        // name in the parent project — the forward path defaults
        // the missing package to the package the link lives in, so
        // the listing does the same from its own `<directory
        // name>`. A linkinfo without a project names no parent, so
        // it carries no target.
        link_error = tag_attr(element, "error").map(|value| xml_unescape(&value));
        let project = tag_attr(element, "project").map(|value| xml_unescape(&value));
        let package = tag_attr(element, "package").map(|value| xml_unescape(&value));
        let own_package = tag_attr(open_tag, "name")
            .map(|value| xml_unescape(&value))
            .and_then(|name| name.split_once('/').map(|(_, package)| package.to_string()));
        if let (Some(project), Some(package)) = (project, package.or(own_package)) {
            linkinfo = Some((project, package));
        }
        // The first linkinfo wins: a listing carries at most one.
        break;
    }
    // The service run state, when the listing carries one: the
    // first `<serviceinfo>` wins (a listing carries at most one). An
    // unknown `code`, or an `xsrcmd5`/`lsrcmd5` that is not exactly
    // 32 hex digits, is a malformed listing, not a state to guess at.
    // The element and its code read through the shared serviceinfo
    // reader, the same one the commit-filelist answer uses.
    let serviceinfo = match find_serviceinfo(inner, &malformed)? {
        Some(tag) => {
            let element = tag.element;
            let code = serviceinfo_code(element, &malformed)?;
            // The md5s are checksums, not free text: a value that is
            // not exactly 32 hex digits would reach the terminal
            // verbatim through the state render and be presented as a
            // checksum, so it is malformed, not a value to carry.
            let xsrcmd5 = match tag_attr(element, "xsrcmd5").map(|value| xml_unescape(&value)) {
                Some(value) if is_md5(&value) => Some(value),
                Some(_) => return Err(malformed()),
                None => None,
            };
            let lsrcmd5 = match tag_attr(element, "lsrcmd5").map(|value| xml_unescape(&value)) {
                Some(value) if is_md5(&value) => Some(value),
                Some(_) => return Err(malformed()),
                None => None,
            };
            let error = if element.trim_end().ends_with('/') {
                None
            } else {
                let after_open = tag.after_open;
                let Some(close_pos) = after_open.find("</serviceinfo>") else {
                    return Err(malformed());
                };
                let inner_si = &after_open[..close_pos];
                let error = element_text(inner_si, "error");
                // An <error> element that never closes is a malformed listing, not a failure without text: element_text returns None for a self-closing <error/>, an unclosed one, and a blank paired one, so tell them apart. A self-closing tag (with or without a space before the slash) and a blank paired tag carry no text and are fine; a paired tag that never closes is not. The first <error> wins, as in element_text, so a second <error> behind a first no-text one is malformed: the server writes at most one, and an unclosed or text-carrying second one must not be silently dropped.
                if error.is_none() {
                    let mut rest = inner_si;
                    let mut seen_error = false;
                    while let Some(pos) = rest.find("<error") {
                        let after = &rest[pos + "<error".len()..];
                        let Some(first) = after.chars().next() else {
                            return Err(malformed());
                        };
                        if !(first.is_whitespace() || first == '/' || first == '>') {
                            rest = after;
                            continue;
                        }
                        if seen_error {
                            return Err(malformed());
                        }
                        seen_error = true;
                        let Some(gt) = find_tag_end(after) else {
                            return Err(malformed());
                        };
                        if after[..gt].trim_end().ends_with('/') {
                            rest = &after[gt..];
                            continue;
                        }
                        // A paired tag: only a blank inner reads as failure without text; a text-carrying one behind a None first read must not be silently dropped.
                        let Some(close) = after[gt + 1..].find("</error>") else {
                            return Err(malformed());
                        };
                        let inner = &after[gt + 1..gt + 1 + close];
                        if !xml_content_blank(&xml_unescape(inner)) {
                            return Err(malformed());
                        }
                        rest = &after[gt + 1 + close + "</error>".len()..];
                    }
                }
                error
            };
            Some(ServiceState {
                code,
                xsrcmd5,
                lsrcmd5,
                // Terminal control characters are stripped from the error
                // text: the listing is server data, and the error reaches
                // the terminal through the state render and through the
                // failure message a working-copy commit raises — strip at
                // the parse, so every consumer sees clean text. Newlines
                // survive: the error is multi-line.
                error: error.map(|text| strip_terminal_controls(&text)),
            })
        }
        None => None,
    };
    Ok(DirectoryListing {
        entries,
        linkinfo,
        link_error,
        serviceinfo,
        srcmd5,
    })
}

/// Parse an OBS package history (`<revisionlist>` with `<revision
/// rev vrev>` children carrying `<srcmd5>`, `<version>`, `<time>`,
/// `<user>`, `<comment>`, and `<requestid>` elements). The body must
/// be a `<revisionlist>` document: a body that is not one is an
/// error, never an empty history. A `<revision>` without numeric
/// `rev`/`vrev` attributes, or with a non-numeric `<time>`, or with a
/// `<srcmd5>` that is not exactly 32 hex digits, is a malformed
/// history. The entries come back in server order (oldest first); the
/// parser preserves it.
pub(crate) fn parse_history(body: &str) -> Result<Vec<HistoryEntry>, GeectlError> {
    let malformed = || malformed_xml_document(body, "revisionlist", "history");
    let doc = open_xml_document(body, "revisionlist", "history")?;
    let Some(inner) = doc.inner else {
        // Self-closing `<revisionlist/>`: no revisions.
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    let mut rest = inner;
    while let Some(pos) = rest.find("<revision") {
        let after_tag = &rest[pos + "<revision".len()..];
        // The tag name must end here: `<revisions>` is not a
        // revision element. The next character is whitespace, `/`,
        // or `>`.
        let Some(first) = after_tag.chars().next() else {
            return Err(malformed());
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        let Some(end) = find_tag_end(after_tag) else {
            return Err(malformed());
        };
        let element = &after_tag[..end];
        let rev = match tag_attr(element, "rev") {
            Some(value) => value.parse::<u64>().map_err(|_| malformed())?,
            None => return Err(malformed()),
        };
        let vrev = match tag_attr(element, "vrev") {
            Some(value) => value.parse::<u64>().map_err(|_| malformed())?,
            None => return Err(malformed()),
        };
        let inner = &after_tag[end + 1..];
        let Some(close) = inner.find("</revision>") else {
            return Err(malformed());
        };
        let block = &inner[..close];
        // A blank `<time>` is malformed, not absent: the field is typed (a unix timestamp), so a present-but-blank value is a broken server response.
        let time = match single_element_text(block, "time", "revision", "OBS history response")? {
            Some(value) => Some(value.trim().parse::<u64>().map_err(|_| malformed())?),
            None if has_blank_element(block, "time") => return Err(malformed()),
            None => None,
        };
        // The srcmd5 is a checksum, not free text: a value that is
        // not exactly 32 hex digits is malformed, not a history
        // entry to record. It may be absent.
        let srcmd5 = match single_element_text(block, "srcmd5", "revision", "OBS history response")?
        {
            Some(value) if is_md5(&value) => Some(value),
            Some(_) => return Err(malformed()),
            // A blank `<srcmd5>` is malformed like a non-hex one, not absent: the field is typed (a checksum).
            None if has_blank_element(block, "srcmd5") => return Err(malformed()),
            None => None,
        };
        entries.push(HistoryEntry {
            rev,
            vrev,
            srcmd5,
            version: single_element_text(block, "version", "revision", "OBS history response")?,
            time,
            user: single_element_text(block, "user", "revision", "OBS history response")?,
            comment: single_element_text(block, "comment", "revision", "OBS history response")?,
            request_id: single_element_text(
                block,
                "requestid",
                "revision",
                "OBS history response",
            )?,
        });
        rest = &inner[close + "</revision>".len()..];
    }
    Ok(entries)
}

/// A unified diff of `old` against `new`, in the standard form:
/// `--- <old_path>` / `+++ <new_path>` headers, `@@ -a,b +c,d @@`
/// hunks with three lines of context, `-`/`+`/context lines. The
/// diff is computed on lines (LCS-based); a file that exists on one
/// side only is rendered with `/dev/null` on the missing side. The
/// LCS table is quadratic in the file sizes, so very large files are
/// expensive to diff — the callers diff package text files, which are
/// small. An empty diff (identical contents) is an empty string:
/// there is nothing to show.
pub(crate) fn unified_diff(old_path: &str, old: &str, new_path: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let n = old_lines.len();
    let m = new_lines.len();
    // LCS table: `table[i][j]` is the LCS length of the suffixes from
    // `i` and `j`.
    let mut table = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            table[i][j] = if old_lines[i] == new_lines[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Op {
        Equal,
        Delete,
        Add,
    }
    let mut ops: Vec<(Op, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            ops.push((Op::Equal, old_lines[i]));
            i += 1;
            j += 1;
        } else if table[i + 1][j] >= table[i][j + 1] {
            ops.push((Op::Delete, old_lines[i]));
            i += 1;
        } else {
            ops.push((Op::Add, new_lines[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push((Op::Delete, old_lines[i]));
        i += 1;
    }
    while j < m {
        ops.push((Op::Add, new_lines[j]));
        j += 1;
    }
    if ops.iter().all(|(op, _)| *op == Op::Equal) {
        return String::new();
    }
    // Group into hunks with three lines of context: hunks merge when
    // the equal run between two changes is at most twice the context.
    const CONTEXT: usize = 3;
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut k = 0;
    while k < ops.len() {
        while k < ops.len() && ops[k].0 == Op::Equal {
            k += 1;
        }
        if k >= ops.len() {
            break;
        }
        let hunk_start = k.saturating_sub(CONTEXT);
        let mut end = k;
        while end < ops.len() {
            if ops[end].0 == Op::Equal {
                let run_start = end;
                while end < ops.len() && ops[end].0 == Op::Equal {
                    end += 1;
                }
                if end >= ops.len() {
                    // Trailing equals: only CONTEXT of them belong.
                    end = run_start + CONTEXT.min(end - run_start);
                    break;
                }
                if end - run_start > 2 * CONTEXT {
                    // Gap too wide: the hunk ends CONTEXT after the
                    // last change.
                    end = run_start + CONTEXT;
                    break;
                }
                // Short gap: absorbed, keep going.
            } else {
                end += 1;
            }
        }
        hunks.push((hunk_start, end));
        k = end;
    }
    let mut out = String::new();
    out.push_str(&format!("--- {old_path}\n+++ {new_path}\n"));
    for (start, end) in hunks {
        // Line numbers before the hunk, then the counts within it.
        let (mut old_line, mut new_line) = (0, 0);
        for (op, _) in &ops[..start] {
            match op {
                Op::Equal => {
                    old_line += 1;
                    new_line += 1;
                }
                Op::Delete => old_line += 1,
                Op::Add => new_line += 1,
            }
        }
        let (mut old_count, mut new_count) = (0, 0);
        for (op, _) in &ops[start..end] {
            match op {
                Op::Equal => {
                    old_count += 1;
                    new_count += 1;
                }
                Op::Delete => old_count += 1,
                Op::Add => new_count += 1,
            }
        }
        let fmt_range = |start: usize, count: usize| -> String {
            if count == 0 {
                // An empty range starts at the line before it.
                format!("{start},0")
            } else if count == 1 {
                format!("{}", start + 1)
            } else {
                format!("{},{}", start + 1, count)
            }
        };
        out.push_str(&format!(
            "@@ -{} +{} @@\n",
            fmt_range(old_line, old_count),
            fmt_range(new_line, new_count)
        ));
        for (op, line) in &ops[start..end] {
            let marker = match op {
                Op::Equal => ' ',
                Op::Delete => '-',
                Op::Add => '+',
            };
            out.push(marker);
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Whether `file` is a `.changes` file: its legacy-encoded bytes
/// transcode instead of failing the UTF-8 check (see
/// [`ObsClient::cat`]).
fn is_changes_file(file: &str) -> bool {
    file.get(file.len().saturating_sub(".changes".len())..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".changes"))
}

/// Read a file's contents for a diff: `Some(text)` when the bytes
/// are text, `None` when they are binary (not valid UTF-8). A
/// `.changes` file transcodes legacy bytes instead of reading
/// binary, as `cat` does; any other non-UTF-8 file is binary, never
/// an error.
fn diff_text(filename: &str, bytes: &[u8]) -> Option<String> {
    if is_changes_file(filename) {
        return Some(decode_legacy_text(bytes));
    }
    if has_suffix_ci(filename, ".spec") {
        // The validators read a `.spec` as lossy text: the diff
        // shows the same text instead of binary-marking it.
        return Some(String::from_utf8_lossy(bytes).into_owned());
    }
    std::str::from_utf8(bytes).ok().map(str::to_string)
}

/// One file's patch from the raw bytes each side read: `old` and
/// `new` are the listing entry plus the bytes read for it, `None`
/// when the side does not carry the file. A text file diffs as a
/// unified diff; a file whose bytes are not text on either side is
/// listed binary with the md5 and size the listing carries (the new
/// side's for an added or modified file, the old side's for a
/// deleted one) and an empty diff. A modified file whose bytes are
/// identical on both sides is no change at all, even when the
/// listing md5s differ (a missing md5 reads as a difference) — the
/// byte twin of the empty-diff guard for text.
fn file_patch_from_bytes(
    name: &str,
    old: Option<(&SourceFile, &[u8])>,
    new: Option<(&SourceFile, &[u8])>,
) -> Option<FilePatch> {
    match (old, new) {
        (None, Some((entry, bytes))) => Some(match diff_text(name, bytes) {
            Some(content) => FilePatch {
                filename: name.to_string(),
                status: FilePatchStatus::Added,
                diff: unified_diff("/dev/null", "", &format!("b/{name}"), &content),
                binary: false,
                md5: None,
                size: None,
            },
            None => FilePatch {
                filename: name.to_string(),
                status: FilePatchStatus::Added,
                diff: String::new(),
                binary: true,
                md5: entry.md5.clone(),
                size: entry.size,
            },
        }),
        (Some((_, old_bytes)), Some((new_entry, new_bytes))) => {
            match (diff_text(name, old_bytes), diff_text(name, new_bytes)) {
                (Some(old_content), Some(new_content)) => {
                    let diff = unified_diff(
                        &format!("a/{name}"),
                        &old_content,
                        &format!("b/{name}"),
                        &new_content,
                    );
                    if diff.is_empty() {
                        None
                    } else {
                        Some(FilePatch {
                            filename: name.to_string(),
                            status: FilePatchStatus::Modified,
                            diff,
                            binary: false,
                            md5: None,
                            size: None,
                        })
                    }
                }
                _ => {
                    if old_bytes == new_bytes {
                        None
                    } else {
                        Some(FilePatch {
                            filename: name.to_string(),
                            status: FilePatchStatus::Modified,
                            diff: String::new(),
                            binary: true,
                            md5: new_entry.md5.clone(),
                            size: new_entry.size,
                        })
                    }
                }
            }
        }
        (Some((entry, bytes)), None) => Some(match diff_text(name, bytes) {
            Some(content) => FilePatch {
                filename: name.to_string(),
                status: FilePatchStatus::Deleted,
                diff: unified_diff(&format!("a/{name}"), &content, "/dev/null", ""),
                binary: false,
                md5: None,
                size: None,
            },
            None => FilePatch {
                filename: name.to_string(),
                status: FilePatchStatus::Deleted,
                diff: String::new(),
                binary: true,
                md5: entry.md5.clone(),
                size: entry.size,
            },
        }),
        (None, None) => None,
    }
}

/// Parse a project meta (`<project>` with `title`, `description`,
/// `url?`, `scmsync?`, `devel?`, persons, groups, and repositories
/// carrying name, architectures, paths, rebuild/block/linkedbuild
/// flags, downloads, release targets, and host systems).
/// The body must be a `<project>` document with a `name` attribute:
/// either is missing and the parse is an error, never a meta with
/// no name. Stray text or a CDATA section inside a `<repository>`
/// or `<download>` is an error too: neither element carries text
/// content. The same rule holds at the project level: stray text or
/// a CDATA section directly under `<project>`, markup inside a text
/// child, and a modeled tag hidden in skipped content are errors
/// too — a `<repository>` hidden in a comment would otherwise read
/// as real.
pub fn parse_project_meta(body: &str) -> Result<ProjectMeta, GeectlError> {
    let malformed = || {
        GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS project meta response: not a <project> document",
        )
    };
    let (open_tag, inner) = meta_envelope(body, "project")?;
    // The same fail-closed rule one level up: a modeled tag hidden
    // in skipped content at the project level would still be read
    // by the descendant readers below, so the gate runs before any
    // of them.
    xml_reject_stray_text(inner, "project", "OBS project meta response")?;
    let name = tag_attr(&open_tag, "name").ok_or_else(malformed)?;
    let devel = {
        let mut found = None;
        for (element, _) in elements(inner, "devel")? {
            if let Some(project) = tag_attr(&element, "project") {
                // A second `<devel>` carrying a project is rejected,
                // not read as the first: a single-value child with
                // two occurrences has no defined kept value, like
                // `<master>` in a download. A `<devel>` without a
                // `project` attribute carries no value and is skipped
                // while scanning.
                if found.is_some() {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        "unexpected OBS project meta response: duplicate <devel> in <project>",
                    ));
                }
                found = Some(xml_unescape(&project));
            }
        }
        found
    };
    // The `kind` attribute on the `<project>` root, carried like
    // `scmsync`: the server sets the kind from it on write and
    // renders it back for a non-standard project. Blank or
    // `standard` reads as absent (canonicalized below); never
    // validated here, so a kind the server gains later round-trips.
    let kind = tag_attr(&open_tag, "kind")
        .map(|value| xml_unescape(&value))
        .filter(|value| !xml_attr_blank(value));
    // The `<maintenance>` element: `<maintains project="..."/>`
    // children naming the projects this project maintains. A
    // second `<maintenance>` is rejected like a second `<devel>`,
    // and a `<maintains>` without a project is malformed like a
    // `<path>` without one.
    let maintenance = {
        let maintenance_elements = elements(inner, "maintenance")?;
        if maintenance_elements.len() > 1 {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS project meta response: duplicate <maintenance> in <project>",
            ));
        }
        let mut maintained = Vec::new();
        for (_, maint_inner) in maintenance_elements {
            // The typed model drops this content, so the parse fails
            // closed on it, like inside a repository.
            xml_reject_stray_text(&maint_inner, "maintenance", "OBS project meta response")?;
            for (maintains_tag, _) in elements(&maint_inner, "maintains")? {
                let project = tag_attr(&maintains_tag, "project").ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::ServerError,
                        "unexpected OBS project meta response: <maintains> without project",
                    )
                })?;
                maintained.push(xml_unescape(&project));
            }
        }
        maintained
    };
    let mut repositories = Vec::new();
    for (element, repo_inner) in elements(inner, "repository")? {
        // The typed model drops this content, so the parse fails closed on it.
        xml_reject_stray_text(&repo_inner, "repository", "OBS project meta response")?;
        let repo_name = tag_attr(&element, "name").ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS project meta response: <repository> without name",
            )
        })?;
        let mut arch = Vec::new();
        for (_, text) in elements(&repo_inner, "arch")? {
            let arch_name = text.trim().to_string();
            if !arch_name.is_empty() {
                arch.push(xml_unescape(&arch_name));
            }
        }
        let mut paths = Vec::new();
        for (path_element, _) in elements(&repo_inner, "path")? {
            let project = tag_attr(&path_element, "project").ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS project meta response: <path> without project",
                )
            })?;
            let repository = tag_attr(&path_element, "repository").ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS project meta response: <path> without repository",
                )
            })?;
            paths.push((xml_unescape(&project), xml_unescape(&repository)));
        }
        let mut downloads = Vec::new();
        for (download_tag, download_inner) in elements(&repo_inner, "download")? {
            // Same fail-closed rule inside `<download>`.
            xml_reject_stray_text(&download_inner, "download", "OBS project meta response")?;
            let url = match quoted_attr_value(&download_tag, "url") {
                Some(url) if !url.is_empty() => url,
                Some(_) => {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        "unexpected OBS project meta response: <download> with empty url",
                    ));
                }
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        "unexpected OBS project meta response: <download> without url",
                    ));
                }
            };
            // The optional download attributes read an empty or
            // whitespace-only value as absent, through the shared
            // `crate::xml::xml_attr_blank` rule like
            // `xml_attr_non_blank` in build.rs: the model
            // treats a blank optional value as unset and rendering
            // drops empty values, so the parse must read them as
            // absent to round-trip. Only the required `url` above
            // distinguishes an empty value from a missing one, and
            // the `<archfilter>` and `<pubkey>` text children below
            // read the same way through `element_text`, which
            // unescapes; their trim and empty filter are the same
            // absent rule.
            let opt_attr = |tag: &str, name: &str| {
                quoted_attr_value(tag, name)
                    .map(|value| xml_unescape(&value))
                    .filter(|value| !xml_attr_blank(value))
            };
            // A second `<master>` is rejected, not read as the
            // first: a single-value child with two occurrences
            // has no defined kept value, and the meta write
            // path refuses the duplicate too.
            let master_elements = elements(&download_inner, "master")?;
            if master_elements.len() > 1 {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS project meta response: duplicate <master> in <download>",
                ));
            }
            let master = master_elements
                .into_iter()
                .map(
                    |(master_tag, _)| match quoted_attr_value(&master_tag, "url") {
                        Some(url) if !url.is_empty() => Ok(DownloadMaster {
                            url: xml_unescape(&url),
                            sslfingerprint: opt_attr(&master_tag, "sslfingerprint"),
                        }),
                        Some(_) => Err(GeectlError::new(
                            ErrorKind::ServerError,
                            "unexpected OBS project meta response: <master> with empty url",
                        )),
                        None => Err(GeectlError::new(
                            ErrorKind::ServerError,
                            "unexpected OBS project meta response: <master> without url",
                        )),
                    },
                )
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .next();
            downloads.push(RepositoryDownload {
                arch: opt_attr(&download_tag, "arch"),
                url: xml_unescape(&url),
                repotype: opt_attr(&download_tag, "repotype"),
                archfilter: single_element_text(
                    &download_inner,
                    "archfilter",
                    "download",
                    "OBS project meta response",
                )?
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
                pubkey: single_element_text(
                    &download_inner,
                    "pubkey",
                    "download",
                    "OBS project meta response",
                )?
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
                master,
            });
        }
        let mut release_targets = Vec::new();
        for (target_tag, _) in elements(&repo_inner, "releasetarget")? {
            let project = tag_attr(&target_tag, "project").ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS project meta response: <releasetarget> without project",
                )
            })?;
            let repository = tag_attr(&target_tag, "repository").ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS project meta response: <releasetarget> without repository",
                )
            })?;
            release_targets.push(ReleaseTarget {
                project: xml_unescape(&project),
                // A release target without a repository is malformed:
                // the server requires both `project` and `repository`.
                repository: xml_unescape(&repository),
                trigger: tag_attr(&target_tag, "trigger").map(|value| xml_unescape(&value)),
            });
        }
        let mut hostsystem = Vec::new();
        for (host_tag, _) in elements(&repo_inner, "hostsystem")? {
            let project = tag_attr(&host_tag, "project").ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS project meta response: <hostsystem> without project",
                )
            })?;
            let repository = tag_attr(&host_tag, "repository").ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS project meta response: <hostsystem> without repository",
                )
            })?;
            hostsystem.push((xml_unescape(&project), xml_unescape(&repository)));
        }
        repositories.push(Repository {
            name: xml_unescape(&repo_name),
            arch,
            paths,
            rebuild: tag_attr(&element, "rebuild").map(|value| xml_unescape(&value)),
            block: tag_attr(&element, "block").map(|value| xml_unescape(&value)),
            linkedbuild: tag_attr(&element, "linkedbuild").map(|value| xml_unescape(&value)),
            downloads,
            release_targets,
            hostsystem,
        });
    }
    let (persons, groups) = meta_roles(inner)?;
    Ok(ProjectMeta {
        name: xml_unescape(&name),
        kind,
        title: single_element_text(inner, "title", "project", "OBS project meta response")?,
        description: single_element_text(
            inner,
            "description",
            "project",
            "OBS project meta response",
        )?,
        url: single_element_text(inner, "url", "project", "OBS project meta response")?,
        scmsync: single_element_text(inner, "scmsync", "project", "OBS project meta response")?,
        devel,
        persons,
        groups,
        repositories,
        maintenance,
    }
    .canonicalize())
}

/// Parse a package meta (`<package>` with `title`, `description`,
/// `url?`, `scmsync?`, `releasename?`, `devel project package?`,
/// `<person userid role/>`, `<group groupid role/>` children, and a
/// `<build>` block of `<disable>`/`<enable>` flags).
/// A `<devel>` without a `package` attribute means the devel package
/// keeps this package's name.
/// The body must be a `<package>` document with `name` and `project`
/// attributes: either is missing and the parse is an error, never a
/// meta with no name.
pub fn parse_package_meta(body: &str) -> Result<PackageMeta, GeectlError> {
    let malformed = || {
        GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS package meta response: not a <package> document",
        )
    };
    let (open_tag, inner) = meta_envelope(body, "package")?;
    // The same fail-closed rule as the project parser: a modeled
    // tag hidden in skipped content at the package level would
    // still be read by the descendant readers below, so the gate
    // runs before any of them.
    xml_reject_stray_text(inner, "package", "OBS package meta response")?;
    let name = tag_attr(&open_tag, "name").ok_or_else(malformed)?;
    let project = tag_attr(&open_tag, "project").ok_or_else(malformed)?;
    let devel = {
        let mut found = None;
        for (element, _) in elements(inner, "devel")? {
            if let Some(devel_project) = tag_attr(&element, "project") {
                // A missing package attribute means the devel package
                // keeps this package's name: the setter omits it in
                // exactly that case (see `set_devel_project`).
                // A second `<devel>` carrying a project is rejected,
                // not read as the first: a single-value child with
                // two occurrences has no defined kept value.
                if found.is_some() {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        "unexpected OBS package meta response: duplicate <devel> in <package>",
                    ));
                }
                let devel_package = tag_attr(&element, "package").unwrap_or_else(|| name.clone());
                found = Some((xml_unescape(&devel_project), xml_unescape(&devel_package)));
            }
        }
        found
    };
    let (persons, groups) = meta_roles(inner)?;
    let build = parse_package_build_flags(inner)?;
    Ok(PackageMeta {
        name: xml_unescape(&name),
        project: xml_unescape(&project),
        title: single_element_text(inner, "title", "package", "OBS package meta response")?,
        description: single_element_text(
            inner,
            "description",
            "package",
            "OBS package meta response",
        )?,
        url: single_element_text(inner, "url", "package", "OBS package meta response")?,
        scmsync: single_element_text(inner, "scmsync", "package", "OBS package meta response")?,
        releasename: single_element_text(
            inner,
            "releasename",
            "package",
            "OBS package meta response",
        )?,
        devel,
        persons,
        groups,
        build,
    })
}

/// Validate the attributes on a flag's opening tag: every attribute
/// must be `repository` or `arch`, may not repeat, and must carry a
/// quoted value (`"` or `'`, whitespace around `=` allowed).
/// Attributes are separated from each other by whitespace, and the
/// self-closing `/` may follow the last value directly. Anything
/// else — an unknown
/// name, a bare name, an unquoted or unterminated value, a blank
/// value, a missing separator, a repeated name — is malformed and
/// fails the parse, so
/// a scoped flag never reads as a broader one. The values themselves
/// are read through `tag_attr` afterwards, which is unambiguous once
/// the structure is validated: no duplicates, all values quoted.
fn validate_flag_attributes(
    open_tag: &str,
    label: &str,
    malformed: &dyn Fn(&str) -> GeectlError,
) -> Result<(), GeectlError> {
    let bytes = open_tag.as_bytes();
    let mut i = 0;
    let mut seen: Vec<&str> = Vec::new();
    while i < bytes.len() {
        // Whitespace between attributes.
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // A trailing `/` ends a self-closing tag; only whitespace
        // may follow it.
        if bytes[i] == b'/' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i != bytes.len() {
                return Err(malformed(&format!(
                    "unexpected content after `/` on <{label}> in <build>"
                )));
            }
            break;
        }
        // The name.
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            return Err(malformed(&format!(
                "unexpected character in attributes on <{label}> in <build>"
            )));
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-' | b'.' | b':'))
        {
            i += 1;
        }
        let name = &open_tag[start..i];
        if !matches!(name, "repository" | "arch") {
            return Err(malformed(&format!(
                "unknown attribute {name} on <{label}> in <build>"
            )));
        }
        if seen.contains(&name) {
            return Err(malformed(&format!(
                "duplicate attribute {name} on <{label}> in <build>"
            )));
        }
        seen.push(name);
        // Whitespace around `=` is allowed; a bare name is not.
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(malformed(&format!(
                "attribute {name} without a value on <{label}> in <build>"
            )));
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        // The value must be quoted; a `/` or the end of the tag
        // right after `=` means the value is missing, not unquoted.
        if i >= bytes.len() || bytes[i] == b'/' {
            return Err(malformed(&format!(
                "missing value for attribute {name} on <{label}> in <build>"
            )));
        }
        if bytes[i] != b'"' && bytes[i] != b'\'' {
            return Err(malformed(&format!(
                "unquoted value for attribute {name} on <{label}> in <build>"
            )));
        }
        let quote = bytes[i];
        i += 1;
        let value_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(malformed(&format!(
                "unterminated value for attribute {name} on <{label}> in <build>"
            )));
        }
        // A blank value reads as absent in `tag_attr`, so a scoped
        // flag with an empty value would read as a global one: reject
        // it here, on the unescaped value, mirroring `tag_attr`'s
        // blank rule (`&#32;` counts as blank too).
        let value = &open_tag[value_start..i];
        let blank = if value.contains('&') {
            xml_attr_blank(&xml_unescape(value))
        } else {
            xml_attr_blank(value)
        };
        if blank {
            return Err(malformed(&format!(
                "blank value for attribute {name} on <{label}> in <build>"
            )));
        }
        i += 1;
        // A separator (whitespace) or the self-closing slash must
        // follow the value: a name directly after the closing quote
        // is a missing separator, not another attribute.
        if i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
            return Err(malformed(&format!(
                "missing separator after attribute {name} on <{label}> in <build>"
            )));
        }
    }
    Ok(())
}

/// Parse the `<build>` block of a package meta document into the
/// build flags it carries, in document order. A package meta without
/// `<build>` reads as no flags; a second `<build>` block is a
/// malformed document and fails the parse, like a duplicate `<devel>`.
/// A flag carries only `repository` and `arch` attributes: any other
/// attribute fails the parse, so a flag the caller cannot model never
/// reads as a flag it does model. Children other than `<disable>` and
/// `<enable>` are skipped, per the gate's unmodeled-children rule:
/// the model carries no entry for them.
fn parse_package_build_flags(inner: &str) -> Result<Vec<BuildFlag>, GeectlError> {
    let malformed = |context: &str| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS package meta response: {context}"),
        )
    };
    let blocks = elements(inner, "build")?;
    if blocks.len() > 1 {
        return Err(malformed("duplicate <build> in package meta"));
    }
    let Some((_, block_inner)) = blocks.into_iter().next() else {
        return Ok(Vec::new());
    };
    // The package-level gate leaves a `<build>` block's own
    // content unchecked (it only looks for package-modeled tags
    // hidden in it), so the block is gated on its own arm here:
    // stray text inside the block, text inside a flag, and a modeled
    // flag hidden in a comment all fail the parse instead of reading
    // as no flags.
    xml_reject_stray_text(&block_inner, "build", "OBS package meta response")?;
    let mut flags = Vec::new();
    for child in XmlChildren::new(&block_inner) {
        let child = match child {
            Ok(child) => child,
            Err(_) => return Err(malformed("malformed content in <build>")),
        };
        let XmlChild::Element {
            start,
            name,
            tag_end,
            ..
        } = child
        else {
            continue;
        };
        let (enabled, label) = match name {
            "disable" => (false, "disable"),
            "enable" => (true, "enable"),
            _ => continue,
        };
        // The opening-tag text starts past `<disable` / `<enable`,
        // the same slice the descendant search hands back.
        let open_tag = &block_inner[start + 1 + name.len()..tag_end - 1];
        // The attributes are validated structurally before any
        // value is read, so a scoped flag never reads as a broader
        // one: see `validate_flag_attributes`.
        validate_flag_attributes(open_tag, label, &malformed)?;
        flags.push(BuildFlag {
            enabled,
            repository: tag_attr(open_tag, "repository").map(|value| xml_unescape(&value)),
            arch: tag_attr(open_tag, "arch").map(|value| xml_unescape(&value)),
        });
    }
    Ok(flags)
}

/// True when `body` is an OBS search collection: it carries a
/// `<collection` tag and a `matches` count. The count is required so
/// a malformed collection cannot read as empty.
fn is_search_collection(body: &str) -> bool {
    body.contains("<collection") && parse_search_matches(body).is_some()
}

/// Whether a search page that parsed no rows is a well-formed
/// empty page past the end of the results: the body is a search
/// collection and the requested offset is at or past its total, so
/// zero rows are expected there. Below the total, zero rows stay
/// suspicious — the server changed shape underneath us.
fn is_past_end_search_page(body: &str, offset: usize) -> bool {
    is_search_collection(body)
        && parse_search_matches(body).is_some_and(|total| offset >= total as usize)
}

/// Parse a package search response (`<collection matches="N">` of
/// `<package name project>` elements with `<title>` and
/// `<description>` children). None when the response is not a
/// collection at all, carries no `matches` count, or says there are
/// matches but none parsed: an unexpected response is an error,
/// never an empty list. An empty collection (with its count) reads
/// as an empty list. A package element without a `name` or `project`
/// attribute is skipped, not an error: only the collection envelope
/// itself is validated here.
pub(crate) fn parse_package_search(body: &str) -> Option<Vec<PackageMatch>> {
    if !is_search_collection(body) {
        return None;
    }
    let matches_count = parse_search_matches(body)?;
    let mut matches = Vec::new();
    for (element, inner) in elements(body, "package").ok()? {
        let (Some(name), Some(project)) =
            (tag_attr(&element, "name"), tag_attr(&element, "project"))
        else {
            continue;
        };
        matches.push(PackageMatch {
            name: xml_unescape(&name),
            project: xml_unescape(&project),
            // Terminal control characters are stripped from the
            // title: it is maintainer text, and it reaches the
            // terminal through the search render. The description
            // stays verbatim — it is JSON-only, never rendered.
            title: single_element_text(&inner, "title", "package", "OBS package search response")
                .ok()
                .flatten()
                .map(|text| strip_terminal_controls(&text)),
            description: single_element_text(
                &inner,
                "description",
                "package",
                "OBS package search response",
            )
            .ok()
            .flatten(),
        });
    }
    // The count says there are matches but none parsed: the server
    // changed shape underneath us, and an empty list here would hide
    // results.
    if matches_count > 0 && matches.is_empty() {
        return None;
    }
    Some(matches)
}

/// Parse a project search response (`<collection matches="N">` of
/// `<project name>` elements with `<title>` and `<description>`
/// children). None on the same fail-closed terms as
/// [`parse_package_search`].
pub(crate) fn parse_project_search(body: &str) -> Option<Vec<ProjectMatch>> {
    if !is_search_collection(body) {
        return None;
    }
    let matches_count = parse_search_matches(body)?;
    let mut matches = Vec::new();
    for (element, inner) in elements(body, "project").ok()? {
        let Some(name) = tag_attr(&element, "name") else {
            continue;
        };
        matches.push(ProjectMatch {
            name: xml_unescape(&name),
            // Same strip as the package search title: maintainer
            // text, reaching the terminal through the search render.
            title: single_element_text(&inner, "title", "project", "OBS project search response")
                .ok()
                .flatten()
                .map(|text| strip_terminal_controls(&text)),
            description: single_element_text(
                &inner,
                "description",
                "project",
                "OBS project search response",
            )
            .ok()
            .flatten(),
        });
    }
    if matches_count > 0 && matches.is_empty() {
        return None;
    }
    Some(matches)
}

/// A parsed published-binary search response: the rows that parsed,
/// and whether the response was incomplete — a malformed row was
/// skipped, the server truncated the result set (`limited="true"` on
/// the collection), or the advertised `matches` count exceeds the
/// parsed rows. An incomplete response never proves absence on its
/// own: a skipped or truncated row may have held the binary that
/// would resolve the lookup.
pub(crate) struct PublishedBinarySearch {
    pub(crate) binaries: Vec<PublishedBinary>,
    pub(crate) incomplete: bool,
}

/// Parse a published-binary search response (`<collection
/// matches="N">` of `<binary name project repository arch>`
/// elements). None when the response is not a collection at all,
/// carries no `matches` count, or says there are matches but none
/// parsed: an unexpected response is an error, never an empty list.
/// An empty collection (with its count) reads as an empty list. A
/// binary element without a `name`, `project`, `repository`, or
/// `arch` attribute is skipped, not an error: only the collection
/// envelope itself is validated here — an entry without an
/// architecture cannot prove an installable binary, so it carries
/// no signal either way. A skipped row, a `limited` flag on the
/// collection, or fewer parsed rows than the advertised `matches`
/// count marks the response incomplete (see
/// [`PublishedBinarySearch`]); the caller decides whether the
/// parsed rows settle the lookup.
pub(crate) fn parse_published_binary_search(body: &str) -> Option<PublishedBinarySearch> {
    if !is_search_collection(body) {
        return None;
    }
    let matches_count = parse_search_matches(body)?;
    // OBS records `matches` before truncating and marks a truncated
    // set with `limited="true"` (bs_srcserver: the count is set, the
    // flag is set, then the rows are spliced to the limit). `limited="1"`
    // is kept for any server emitting the numeric form: the attribute
    // only ever means the set was cut short.
    let limited =
        quoted_attr_value(body, "limited").is_some_and(|value| value == "true" || value == "1");
    let mut matches = Vec::new();
    let mut incomplete = limited;
    for (element, _) in elements(body, "binary").ok()? {
        let (Some(name), Some(project), Some(repository), Some(arch)) = (
            tag_attr(&element, "name"),
            tag_attr(&element, "project"),
            tag_attr(&element, "repository"),
            tag_attr(&element, "arch"),
        ) else {
            incomplete = true;
            continue;
        };
        matches.push(PublishedBinary {
            name: xml_unescape(&name),
            project: xml_unescape(&project),
            repository: xml_unescape(&repository),
            arch: xml_unescape(&arch),
        });
    }
    // The count says there are matches but none parsed: the server
    // changed shape underneath us, and an empty list here would hide
    // results.
    if matches_count > 0 && matches.is_empty() {
        return None;
    }
    // The advertised count is the whole result set: fewer parsed rows
    // than advertised means rows were truncated or skipped, so the
    // response cannot prove absence even when the server carries no
    // `limited` flag.
    if matches.len() < matches_count as usize {
        incomplete = true;
    }
    Some(PublishedBinarySearch {
        binaries: matches,
        incomplete,
    })
}

/// Validate a search term: non-empty, and without a single quote or
/// a backslash. The term goes into a single-quoted XPath string
/// literal, where a quote would break out of the literal (XPath has
/// no string escape). A backslash is literal in XPath, but OBS
/// reuses the literal as a SQL LIKE pattern, where it escapes the
/// next character — a trailing backslash escapes the appended `%`
/// and silently turns a prefix search into an exact match.
pub(crate) fn validate_search_term(term: &str) -> Result<&str, GeectlError> {
    if term.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "search term must not be empty",
        ));
    }
    if term.contains('\'') {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "search term must not contain a single quote: {:?}",
                crate::url::sanitize_url_for_error(term)
            ),
        ));
    }
    if term.contains('\\') {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "search term must not contain a backslash: {:?}",
                crate::url::sanitize_url_for_error(term)
            ),
        ));
    }
    Ok(term)
}

/// Validate an equality-match term: only non-empty is required.
/// The value goes into the match through
/// `xpath_string_literal`, which owns quoting, so a quote in the
/// value cannot break out of the literal. The quote and backslash
/// bans in `validate_search_term` guard LIKE prefix searches, not
/// equality matches: a person search matches a login by equality,
/// and a server-valid login carrying a quote (`o'brien`) is
/// checked, not refused.
pub(crate) fn validate_equality_search_term(term: &str) -> Result<&str, GeectlError> {
    if term.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "search term must not be empty",
        ));
    }
    Ok(term)
}

/// The match for a person-or-groups search: the direct-person term
/// plus one `group/@groupid` term per group. With no groups it is
/// exactly the direct-person term.
fn person_or_groups_match(userid: &str, groups: &[String]) -> Result<String, GeectlError> {
    let userid = validate_equality_search_term(userid)?;
    let mut match_expr = format!("person/@userid={}", xpath_string_literal(userid));
    for group in groups {
        let group = validate_equality_search_term(group)?;
        match_expr.push_str(&format!(
            " or group/@groupid={}",
            xpath_string_literal(group)
        ));
    }
    Ok(match_expr)
}

/// Parse an owner search response (`<collection>` of `<owner
/// rootproject project package?>` elements with `<person name
/// role/>` and `<group name role/>` children — `name`, not
/// `userid`). None when the response is not a collection at all, or
/// when a `matches` count is present but does not parse: an
/// unexpected response is an error, never an empty list. An owner
/// element without its `project` attribute is skipped, not an error:
/// only the collection envelope itself is validated here. A missing
/// or empty `rootproject` reads as an empty root project: the
/// server's owner template assigns `rootproject` unconditionally
/// (unlike `package`, which it emits only when present), so a
/// missing attribute is a malformed element, not a distinct
/// root-project state — and the real Container response carries
/// `rootproject=""` for real owners, so dropping them would
/// under-report the search. `project` is the owner's identity (an
/// element without it is skipped); `rootproject` is provenance only.
/// The `matches` count
/// is not required: the owner search renders a collection either way,
/// and refusing on a missing count would refuse a valid empty answer.
pub(crate) fn parse_owners(body: &str) -> Option<Vec<Owner>> {
    if !body.contains("<collection") {
        return None;
    }
    if body.contains("matches=") && parse_search_matches(body).is_none() {
        return None;
    }
    let mut owners = Vec::new();
    for (element, inner) in elements(body, "owner").ok()? {
        let Some(project) = tag_attr(&element, "project") else {
            continue;
        };
        // A missing or empty `rootproject` reads as an empty root
        // project: the server assigns the attribute unconditionally,
        // so missing is a malformed element, not a distinct state —
        // and `tag_attr` maps an empty value to None, so the two
        // read the same here anyway. The real Container response
        // carries `rootproject=""` for real owners; skipping them
        // would under-report the search.
        let root_project = tag_attr(&element, "rootproject").unwrap_or_default();
        let package = tag_attr(&element, "package").map(|value| xml_unescape(&value));
        let mut persons = Vec::new();
        for (person_element, _) in elements(&inner, "person").ok()? {
            if let (Some(name), Some(role)) = (
                tag_attr(&person_element, "name"),
                tag_attr(&person_element, "role"),
            ) {
                persons.push(NamedRole {
                    // Terminal control characters are stripped from
                    // the owner name: it is server-reported free
                    // text, and it reaches the terminal through the
                    // owner render. (Meta role names are stripped
                    // at the render only — they round-trip to the
                    // server on a role grant.)
                    name: strip_terminal_controls(&xml_unescape(&name)),
                    role: xml_unescape(&role),
                    email: None,
                    realname: None,
                });
            }
        }
        let mut groups = Vec::new();
        for (group_element, _) in elements(&inner, "group").ok()? {
            if let (Some(name), Some(role)) = (
                tag_attr(&group_element, "name"),
                tag_attr(&group_element, "role"),
            ) {
                groups.push(NamedRole {
                    // Same strip as the owner person names.
                    name: strip_terminal_controls(&xml_unescape(&name)),
                    role: xml_unescape(&role),
                    email: None,
                    realname: None,
                });
            }
        }
        owners.push(Owner {
            root_project: xml_unescape(&root_project),
            project: xml_unescape(&project),
            package,
            persons,
            groups,
        });
    }
    Some(owners)
}

/// Parse a person document (`<person>` with `<login>`, `<email?>`,
/// `<realname?>`, `<state>`, and `<globalrole>*` children). None
/// when the body is not a `<person>` document, or when it carries no
/// login or state: a person without an identity is an unexpected
/// response, never a person with empty fields. Email is optional —
/// a person without one parses with `email: None`.
pub(crate) fn parse_person(body: &str) -> Option<Person> {
    let (_, inner) = meta_envelope(body, "person").ok()?;
    let token = |tag: &str| -> Option<String> {
        single_element_text(inner, tag, "person", "OBS person response")
            .ok()
            .flatten()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    Some(Person {
        login: token("login")?,
        // Terminal control characters are stripped from the email
        // and real name: they are account-holder free text, and
        // both reach the terminal through the person render (and
        // the email through owner role lines).
        email: token("email").map(|value| strip_terminal_controls(&value)),
        realname: token("realname").map(|value| strip_terminal_controls(&value)),
        state: token("state")?,
    })
}

/// Parse a group read (`<group>` with `<person userid/>`
/// members). None when the response is not a group document: an
/// unexpected response is an error, never an empty list. A
/// `<person>` without a userid is skipped, not an error: only the
/// group envelope itself is validated here. A group with no
/// members reads as an empty list.
pub(crate) fn parse_group_members(body: &str) -> Option<Vec<String>> {
    let (_, inner) = meta_envelope(body, "group").ok()?;
    let mut members = Vec::new();
    for (element, _) in elements(inner, "person").ok()? {
        if let Some(userid) = tag_attr(&element, "userid") {
            members.push(xml_unescape(&userid));
        }
    }
    Some(members)
}

/// Validate a login name against the server's format: the shared
/// rule in [`crate::obs_name::valid_obs_login`], applied here on
/// the person read. The rule lives in one place so the forward
/// check, the meta leaves and this read never diverge again.
fn validate_login(login: &str) -> Result<(), GeectlError> {
    if valid_obs_login(login) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS login name: {login:?}"),
        ))
    }
}

/// Refuse a revision no `?rev=` read can carry: a git SHA is not
/// an OBS revision, and revision 0 names nothing. The one guard
/// for every revision-carrying leaf, so the wording changes in
/// one place instead of once per leaf.
pub(crate) fn assert_obs_revision(rev: Option<&RevisionSpec>) -> Result<(), GeectlError> {
    if let Some(RevisionSpec::Rev(0)) = rev {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "invalid revision: 0",
        ));
    }
    if let Some(RevisionSpec::Sha(_)) = rev {
        return Err(RevisionSpec::sha_not_obs_revision(
            "pin an OBS revision number or srcmd5",
        ));
    }
    Ok(())
}

/// What a `_scmsync.obsinfo` read found: absent, usable, or
/// present-but-unusable. The split lets the callers decide the
/// unusable case: the detection paths fail closed on it (a
/// malformed record must never read as "not git-backed"), while
/// forward verification reads it as no scmsync (an unverifiable
/// hit the forward loop skips).
enum ObsinfoRead {
    /// No `_scmsync.obsinfo` file (a 404).
    Absent,
    /// The file exists and carries a usable `url` and
    /// `revision`, plus the raw body it was parsed from.
    Found { url: String, body: String },
    /// The file exists but carries no usable `url`/`revision`:
    /// a malformed server record.
    Unusable,
}

impl<'a> ObsClient<'a> {
    /// Return the recorded devel project and package for `package`
    /// in project `project`, with the index that answered, or None
    /// when no devel mapping is registered. `GET
    /// /source/<project>/<package>/_meta`, with the client's
    /// credentials. The pair comes from the package meta (`<devel
    /// project package/>`): the package half can differ from the
    /// queried package name, so only the pair carries it. A 404 is
    /// None as well: the package is not there, so it has no devel
    /// mapping. Any other failed lookup is an error, never None.
    /// For a Factory package whose meta records no devel, the
    /// Factory devel-packages file answers instead: a git-backed
    /// devel package carries no `<devel>` in its meta, only a line
    /// in `pkgs/_meta/devel_packages`.
    pub fn devel_project(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<DevelRecord>, GeectlError> {
        validate_project_package(project, package)?;
        let meta = match self.package_meta(project, package) {
            Ok(meta) => meta,
            // A 404 means the package (or the project itself) is not
            // there, so it has no devel mapping — that is None, not
            // a failed lookup. Any other failure stays an error.
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some((devel_project, devel_package)) = meta.devel else {
            // No recorded devel in the meta: for a Factory package
            // the git index answers instead. Any other project has
            // no such index, so no record stays None.
            if project != FACTORY_PROJECT {
                return Ok(None);
            }
            return Ok(self
                .devel_packages_lookup(package)?
                .map(|(project, package)| DevelRecord {
                    project,
                    package,
                    source: DevelSource::DevelPackages,
                }));
        };
        // Both halves come from network XML, so they are validated at
        // the source like any other interpolated value: a devel name
        // that is not a valid OBS name is unexpected server data
        // (ServerError), not a caller mistake — the caller-supplied
        // names are what InvalidInput is for.
        for (label, value) in [("project", &devel_project), ("package", &devel_package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        Ok(Some(DevelRecord {
            project: devel_project,
            package: devel_package,
            source: DevelSource::ObsMeta,
        }))
    }

    /// The default submit target for a source package: the
    /// recorded devel project and package of `factory_package` in
    /// openSUSE:Factory (the `remote devel-project` read). The
    /// Factory package is the target package when the caller names
    /// one explicitly, else the source package — a rename keeps its
    /// Factory name, so the record must be read for the name the
    /// target carries, never assumed to be the source name. When the
    /// source IS the recorded devel project and package, the target
    /// is Factory itself — a devel filing goes to Factory, never to
    /// itself. None when Factory records no devel for the package:
    /// the caller names the target explicitly instead.
    pub fn default_submit_target(
        &self,
        source_project: &str,
        source_package: &str,
        factory_package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        match self.devel_project(FACTORY_PROJECT, factory_package)? {
            Some(record)
                if record.project == source_project && record.package == source_package =>
            {
                Ok(Some((
                    FACTORY_PROJECT.to_string(),
                    factory_package.to_string(),
                )))
            }
            Some(record) => Ok(Some((record.project, record.package))),
            None => Ok(None),
        }
    }

    /// Return the devel package's Version of `package`, or None when
    /// the package has no devel mapping or its spec carries no
    /// Version. A failed lookup is an error, never None — including a
    /// missing spec file: the devel package may carry no spec, or the
    /// spec may keep the Factory package name after a rename, so the
    /// `{devel_package}.spec` read can 404 with `NotFound`. The spec is
    /// read from the devel package, not the queried package: the
    /// devel package name can differ from the queried one.
    pub fn devel_version(&self, package: &str) -> Result<Option<String>, GeectlError> {
        // `devel_project` validates both halves at the source, so
        // the names are safe to interpolate here.
        let record = match self.devel_project(FACTORY_PROJECT, package)? {
            Some(record) => record,
            None => return Ok(None),
        };
        let (project, devel_package) = (record.project, record.package);
        let spec = self.cat(
            &project,
            &devel_package,
            &format!("{devel_package}.spec"),
            None,
        )?;
        Ok(extract_spec_version(&spec))
    }

    /// Return the `Version:` of package `package` in project
    /// `project`. The spec is named `{package}.spec` — the OBS
    /// convention — read through the authenticated route, so a
    /// hidden package reads when credentials are held. When that
    /// name 404s, the
    /// expanded listing is read instead: a package whose spec kept
    /// another name after a rename still yields its one spec,
    /// while a listing that 404s is a package that is not there.
    /// A present package with no spec at all is `NoSpec`, and a
    /// spec with no `Version:` is `Present(None)` — present but
    /// unreadable either way, not absent. Several spec files with
    /// none named after the package refuse, naming them, instead
    /// of guessing a file and comparing the wrong version.
    #[allow(dead_code)]
    pub(crate) fn package_spec_version(
        &self,
        project: &str,
        package: &str,
    ) -> Result<SpecVersion, GeectlError> {
        validate_project_package(project, package)?;
        let spec_name = format!("{package}.spec");
        match self.cat(project, package, &spec_name, None) {
            Ok(spec) => Ok(SpecVersion::Present(extract_spec_version(&spec))),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                self.spec_version_from_listing(project, package)
            }
            Err(err) => Err(err),
        }
    }

    /// The `{package}.spec` fallback of
    /// [`ObsClient::package_spec_version`]: read the expanded
    /// listing — links resolved, so a linked package shows the
    /// spec it builds from — and take the one `.spec` file it
    /// carries. A listing that 404s is a package that is not there
    /// for this caller. No spec at all is `NoSpec` — present but
    /// unreadable; several specs with none named after the
    /// package refuse,
    /// naming them, instead of guessing.
    #[allow(dead_code)]
    fn spec_version_from_listing(
        &self,
        project: &str,
        package: &str,
    ) -> Result<SpecVersion, GeectlError> {
        let listing = match self.directory_listing_expanded_rev(project, package, None) {
            Ok(listing) => listing,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(SpecVersion::Absent);
            }
            Err(err) => return Err(err),
        };
        let specs: Vec<&str> = listing
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .filter(|name| name.ends_with(".spec"))
            .collect();
        match specs.as_slice() {
            [] => Ok(SpecVersion::NoSpec),
            [spec_name] => {
                let spec = self.cat(project, package, spec_name, None)?;
                Ok(SpecVersion::Present(extract_spec_version(&spec)))
            }
            _ => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot read the Version of {project}/{package}: several spec files and none is named {package}.spec ({})",
                    specs
                        .iter()
                        .map(|name| format!("{name:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }

    /// Return the package's Version in every still-supported
    /// product ([`SUPPORTED_PRODUCTS`]), in list order: the version
    /// matrix a CVE triage or an update decision reads before
    /// judging whether a fix has landed everywhere. The reads keep
    /// the client's credentials, so a hidden package reads when
    /// credentials are held; without them the call fails closed
    /// with MissingCredentials before any read. A product that
    /// does not carry the package, or a spec that carries no
    /// Version, reads as absent. Any other failure fails the whole
    /// call:
    /// a partial matrix must never read as a complete one. A spec
    /// that kept its old name after a rename is found by listing
    /// the package (see [`Self::renamed_spec_version`]).
    pub fn package_versions(&self, package: &str) -> Result<Vec<ProductVersion>, GeectlError> {
        validate_obs_names(&[("package", package)])?;
        let spec_file = format!("{package}.spec");
        let mut versions = Vec::with_capacity(SUPPORTED_PRODUCTS.len());
        for product in SUPPORTED_PRODUCTS {
            let version = match self.cat_expanded(product, package, &spec_file, None) {
                Ok(spec) => extract_spec_version(&spec),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    self.renamed_spec_version(product, package)?
                }
                Err(e) => return Err(e),
            };
            versions.push(ProductVersion {
                product: product.to_string(),
                version,
            });
        }
        Ok(versions)
    }

    /// The Version of the single `.spec` a package carries under a
    /// name other than `{package}.spec` — the spec kept its old name
    /// after a rename — or None when the product does not carry the
    /// package or the package carries no spec. The listing and the
    /// read are link-expanded and keep the client's credentials, so
    /// a renamed spec behind a link reads, and a hidden package
    /// reads when credentials are held. Several `.spec` files name
    /// no single version, so that fails the call instead of guessing
    /// one; a listed spec that 404s on the read is a stale listing
    /// and fails too. A 404 listing is a missing package — unless
    /// the product itself is gone for this caller, which fails the
    /// call instead of reading as an absent package.
    fn renamed_spec_version(
        &self,
        product: &str,
        package: &str,
    ) -> Result<Option<String>, GeectlError> {
        let listing = match self.directory_listing_expanded_rev(product, package, None) {
            Ok(listing) => listing,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                self.ensure_product_visible(product)?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let specs: Vec<&str> = listing
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .filter(|name| has_suffix_ci(name, ".spec"))
            .collect();
        match specs.as_slice() {
            [] => Ok(None),
            [spec_name] => match self.cat_expanded(product, package, spec_name, None) {
                Ok(spec) => Ok(extract_spec_version(&spec)),
                Err(e) if e.kind() == ErrorKind::NotFound => Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "stale listing in {product}/{package}: listed spec {:?} vanished before it could be read",
                        spec_name
                    ),
                )),
                Err(e) => Err(e),
            },
            _ => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "multiple spec files in {product}/{package}: {}; no single version to report",
                    specs
                        .iter()
                        .map(|name| format!("{name:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }

    /// A package listing 404s for a missing package and for a
    /// missing product alike: before reporting no version, check
    /// the product itself exists for this caller, so a deleted or
    /// renamed `SUPPORTED_PRODUCTS` entry fails the call instead
    /// of reading as an absent package. One authenticated meta
    /// read decides: the client always carries credentials, so
    /// there is no anonymous route to retry on, and a 404 means
    /// no project is visible to this caller — deleted, renamed,
    /// or hidden from these credentials.
    fn ensure_product_visible(&self, product: &str) -> Result<(), GeectlError> {
        match self.project_meta(product) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "product {product} in SUPPORTED_PRODUCTS has no project visible to this caller: deleted, renamed, or hidden"
                ),
            )),
            Err(e) => Err(e),
        }
    }

    /// Delete `project`/`package` from OBS (`DELETE
    /// /source/<project>/<package>`): the manual branch cleanup.
    /// Requests filed through this library clean up on accept by
    /// default (see [`SrPayload`]), so this is for the branches the
    /// server-side cleanup never reaches: a superseded request's
    /// branch, a declined request's branch, and any branch whose
    /// request was filed without the cleanup attribute. Requires
    /// credentials; without them the call fails loudly before any
    /// request. Takes the caller's [`DryRun`]: in dry-run the delete
    /// is recorded in the plan and nothing is deleted, so a dry-run
    /// caller cannot mutate the server by invoking this directly.
    ///
    /// The delete is refused while requests in `new`, `review`, or
    /// `declined` state involve the package as a submit source or
    /// target — unless `force` is set. That refusal is the library's
    /// own guard, and it exists because the API does NOT refuse: a
    /// package delete revokes the requests that have it as source and
    /// declines the ones that have it as target
    /// (`Package#revoke_requests_with_self_as_source` /
    /// `#decline_requests_with_self_as_target`), with the comment
    /// "The package 'X/Y' has been removed". Deleting a branch with a
    /// live submit request would silently kill that request, so the
    /// guard names the blocking requests and refuses instead. The
    /// state set is exactly the set the API touches — osc's
    /// `delete_package` pre-check covers the same set, so here osc and
    /// the API agree; they differ only in mechanism (osc refuses, the
    /// API closes).
    ///
    /// `force` bypasses the open-requests guard AND is forwarded
    /// as `force=1` to the API, which also bypasses the server's
    /// weak-dependency guard (`check_weak_dependencies!`: refuse
    /// when other packages use this one as their devel package).
    /// That is osc's `force` semantics, and it is the only way a
    /// delete with blocking requests proceeds — the caller has
    /// verified the requests are abandonable. A review by the
    /// package on an open request is NOT covered by the guard: the
    /// delete only obsoletes that review (`obsolete_reviews_for_self`)
    /// without changing the request's state.
    ///
    /// `force` does not bypass the devel guard: the delete is
    /// refused while any package records this package as its devel
    /// package, naming the dependents — the server's weak-dependency
    /// guard is bypassed by `force=1`, so this guard is what stands
    /// between a forced delete and a broken dependent link. The way
    /// out is to move the devel link first with change_devel
    /// (source = the new devel project, target = the package).
    ///
    /// `force` does NOT bypass the opt-in devel-project write
    /// guard (`GEECTL_GUARD_DEVEL_WRITES=1`): deleting a package
    /// from its own devel project is refused unless the caller
    /// passes the separate bypass — the CLI derives it from
    /// `--bypass-devel-guard`, so a guarded delete that must also
    /// force the server passes both flags. That guard is about the
    /// target project;
    /// the dependents guard above is about other packages
    /// recording this one as their devel package, and `force`
    /// does not bypass that one either.
    ///
    /// `message` is forwarded as `comment` to the API, recorded on
    /// the delete like osc's `-m` — the same parameter
    /// `delete_project` sends. An unset message means the server's
    /// default. A set message is validated before the dry-run
    /// guard: empty, longer than 2048 bytes, or containing control
    /// characters is refused.
    ///
    /// Success is the `<status code="ok"/>` body: any other body is
    /// a server error, never success. A delete that times out leaves
    /// the state unknown (the package may or may not be gone) — the
    /// caller checks the server state instead of assuming.
    pub fn delete_package(
        &self,
        project: &str,
        package: &str,
        options: &DeletePackageOptions,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        validate_project_package(project, package)?;
        // Validate the message before the dry-run guard, so a
        // dry-run plan never promises a delete the server would
        // refuse.
        if let Some(message) = &options.message {
            validate_delete_message(message)?;
        }
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a delete the live path would refuse
        // — the same position as `undelete_package`. It does not
        // replace the devel-package guard below: that one refuses
        // deleting a package other packages record as their devel
        // package, with or without `force`.
        refuse_devel_project_target(self, project, package, "delete-package", bypass)?;
        // The dry-run guard: in dry-run the delete is recorded in the
        // plan and nothing is deleted — not even the pre-check search
        // runs, since a dry-run delete has nothing it must read.
        // Without this, a dry-run caller invoking delete directly
        // would mutate the server. The plan names the set options:
        // a plan that hides them misstates the delete.
        let plan = format!(
            "delete package {project}/{package}{} (unverified: dry-run does not check for open requests or a devel-package use)",
            delete_package_option_suffix(options, bypass)
        );
        if !dry_run.allow(&plan) {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot delete a package without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        if !options.force {
            let blocking = self.open_requests_for_package(project, package)?;
            if !blocking.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to delete {project}/{package}: open submit request(s) {} involve it (a delete would revoke them as source / decline them as target); supersede, accept, or decline them first, or pass force",
                        blocking.join(", ")
                    ),
                ));
            }
        }
        // The devel guard: a package that is the devel package of
        // another package is refused, with or without `force` —
        // deleting it breaks the dependent's link to it, and `force`
        // cannot substitute for moving the link first.
        refuse_delete_of_devel_package(self, project, package)?;
        let mut query: Vec<(&str, &str)> = Vec::new();
        if options.force {
            query.push(("force", "1"));
        }
        if let Some(message) = &options.message {
            query.push(("comment", message));
        }
        let url = build_url(&self.base, &["source", project, package], &query);
        let body = self.http.delete(&url, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS delete response for package {project}/{package}"),
            ))
        }
    }

    /// Validate a project-create request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live create should run.
    pub(crate) fn create_project_plan(
        project: &str,
        title: &str,
        description: &str,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        // The dry-run guard: in dry-run the creation is recorded in
        // the plan and nothing is created. The CLI resolves
        // credentials before calling this; the plan itself reads no
        // server. Without this, a dry-run caller invoking create
        // directly would mutate the server.
        Ok(dry_run.allow(&format!(
            "create project {project}{}",
            create_title_description_suffix(title, description)
        )))
    }

    /// Create project `project` on OBS (`PUT /source/<project>/_meta`)
    /// with the given title and description. Requires credentials;
    /// without them the call fails loudly before any request. In
    /// dry-run the creation is recorded in the plan and nothing is
    /// created — the CLI resolves credentials before calling this,
    /// and the plan itself reads no server.
    ///
    /// An agent creates a branch project before filing a submit
    /// request — a fresh project per update, so the accepted branch
    /// dies on accept and never piles up — so project creation
    /// belongs in the library, not in test setup: freshcrab needs
    /// exactly this operation when it migrates its branch creation
    /// onto geectl. Success is the `<status code="ok"/>` body: any
    /// other body is a server error, never success.
    pub fn create_project(
        &self,
        project: &str,
        title: &str,
        description: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        if !Self::create_project_plan(project, title, description, dry_run)? {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot create a project without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let meta = format!(
            "<project name=\"{}\"><title>{}</title><description>{}</description></project>",
            xml_escape(project),
            xml_escape(title),
            xml_escape(description),
        );
        let url = build_url(&self.base, &["source", project, "_meta"], &[]);
        let body = self.http.put(&url, &meta, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS create-project response for project {project}"),
            ))
        }
    }

    /// PUT `url` with `body`, retrying a not-found while `budget`
    /// lasts: the server's API answers before its backend has
    /// registered a just-created parent, so a PUT that follows a
    /// creation can 404 on a parent that is about to exist. Only a
    /// not-found retries — a 410 maps to the same kind — and the
    /// retry sleeps 500 ms between attempts (floored by any named
    /// `Retry-After` wait; an unusable or past-cap header refuses
    /// the retry), so a genuinely missing
    /// parent still fails loudly once the budget runs out instead of
    /// hanging. The PUT is idempotent, so a retry cannot duplicate
    /// anything. Callers pass the budget; [`ObsClient::create_package`]
    /// passes 30 s. The budget governs retry admission, not
    /// cancellation of an in-flight request: a retry is admitted
    /// only when the full delay still fits inside the
    /// budget, and the deadline is re-checked on wake, so no PUT
    /// starts past the deadline. Either way the original
    /// not-found is returned. The decision is the shared
    /// [`crate::obs::client::admit_retry_delay`], read on the
    /// client's retry clock, so the wake path is deterministic in
    /// tests.
    fn put_with_registration_retry(
        &self,
        url: &str,
        body: &str,
        budget: std::time::Duration,
    ) -> Result<String, GeectlError> {
        let deadline = self.retry_clock.now() + budget;
        let delay = std::time::Duration::from_millis(500);
        let mut probe = 0;
        loop {
            match self.http.put(url, body, &self.credentials) {
                Ok(body) => return Ok(body),
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    // The shared cadence admission: an
                    // unusable `Retry-After` or a past-cap
                    // wait returns the error instead of
                    // re-issuing sooner than asked.
                    let Some(delay) = crate::http::cadence_retry_delay(
                        err.retry_after_signal(),
                        err.kind(),
                        delay,
                    ) else {
                        return Err(err);
                    };
                    // Retry admission is the shared
                    // [`crate::obs::client::admit_retry_delay`]
                    // decision: only sleep when the full delay still
                    // fits inside the budget, so the next PUT cannot
                    // start past the deadline, and re-check the
                    // deadline on wake, so a delayed wake cannot
                    // start one past it either. Either refusal
                    // returns the original not-found.
                    if !crate::obs::client::admit_retry_delay(
                        self.retry_clock.as_ref(),
                        deadline,
                        delay,
                    ) {
                        return Err(err);
                    }
                    probe += 1;
                    self.debug.emit(&format!(
                        "retry: create_package registration probe {probe}/{}: still not found",
                        Self::format_budget(budget)
                    ));
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Validate a package-create request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live create should run.
    pub(crate) fn create_package_plan(
        project: &str,
        package: &str,
        title: &str,
        description: &str,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_project_package(project, package)?;
        // The dry-run guard: in dry-run the creation is recorded in
        // the plan and nothing is created. The CLI resolves
        // credentials before calling this; the plan itself reads no
        // server. Without this, a dry-run caller invoking create
        // directly would mutate the server.
        Ok(dry_run.allow(&format!(
            "create package {project}/{package}{}",
            create_title_description_suffix(title, description)
        )))
    }

    /// Create package `package` in project `project` on OBS (`PUT
    /// /source/<project>/<package>/_meta`) with the given title and
    /// description. Requires credentials; without them the call fails
    /// loudly before any request. In dry-run the creation is recorded
    /// in the plan and nothing is created — the guard answers before the method's internal credentials check, like `delete_package`.
    ///
    /// An agent creates the package it submits from — the branch
    /// package — so package creation belongs in the library next to
    /// [`ObsClient::create_project`]: freshcrab needs exactly this
    /// operation when it migrates its branch creation onto geectl.
    /// Success is the `<status code="ok"/>` body: any other body is
    /// a server error, never success.
    ///
    /// The PUT retries a not-found for a bounded 30 s: the server's
    /// API and backend are separate processes, and the API replies to
    /// the project creation before the backend has the project
    /// registered — the immediately following package creation can
    /// then 404 on the just-created project (seen on live run
    /// 44876734097). Only a not-found retries, so anything else still
    /// fails loudly; a genuinely missing project takes about 30 s to
    /// fail instead of failing fast.
    pub fn create_package(
        &self,
        project: &str,
        package: &str,
        title: &str,
        description: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        if !Self::create_package_plan(project, package, title, description, dry_run)? {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot create a package without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let meta = format!(
            "<package name=\"{}\" project=\"{}\"><title>{}</title><description>{}</description></package>",
            xml_escape(package),
            xml_escape(project),
            xml_escape(title),
            xml_escape(description),
        );
        let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        let body =
            self.put_with_registration_retry(&url, &meta, std::time::Duration::from_secs(30))?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS create-package response for package {project}/{package}"),
            ))
        }
    }

    /// Upload file `filename` with `content` into package `package`
    /// in project `project` on OBS (`PUT
    /// /source/<project>/<package>/<filename>`). Requires credentials;
    /// without them the call fails loudly before any request. In
    /// dry-run the upload is recorded in the plan and nothing is
    /// uploaded — the guard refuses up front, before the plan (see
    /// [`refuse_maintained_product_target`]) — and the result is
    /// `None`, like `SrFiling::file` in dry-run.
    ///
    /// An agent uploads the files it submits — the spec, the
    /// `.changes` entry — into the branch package before filing, so
    /// file upload belongs in the library next to
    /// [`ObsClient::create_project`]: freshcrab needs exactly this
    /// operation when it migrates its branch creation onto geectl.
    /// The content is text (a spec, a `.changes` entry, a service
    /// file); binary content is out of scope for this operation.
    /// Returns the new revision number. Success is the backend's
    /// `<revision rev="N" .../>` document, not a `<status code="ok"/>`:
    /// the API streams the backend's answer back
    /// (`SourcePackageController#update_file` passes the request
    /// through to `bs_srcserver::putfile`, which returns the new
    /// revision), so any other body is a server error, never success.
    pub fn upload_file(
        &self,
        project: &str,
        package: &str,
        filename: &str,
        content: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<Option<u64>, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(filename) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {filename:?}"),
            ));
        }
        // A maintained product is never written into directly: the
        // refusal runs before the dry-run plan, so the plan refuses
        // an upload the live path would refuse.
        refuse_maintained_product_target(
            self,
            project,
            "upload-file",
            dry_run,
            GuardRoute::ServerMediated,
        )?;
        // The opt-in devel-project guard, like the refusal above:
        // off by default (`GEECTL_GUARD_DEVEL_WRITES=1` opts in),
        // `--force` bypasses it.
        refuse_devel_project_target(self, project, package, "upload-file", bypass)?;
        // The dry-run guard: in dry-run the upload is recorded in the
        // plan and nothing is uploaded — not even the credentials
        // check runs. Without this, a dry-run caller invoking upload
        // directly would mutate the server.
        if !dry_run.allow(&format!(
            "upload file {project}/{package}/{filename}{} (unverified: dry-run does not check the package exists)",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(None);
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot upload a file without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(&self.base, &["source", project, package, filename], &[]);
        let body = self.http.put_file(&url, content, &self.credentials)?;
        match parse_revision(&body) {
            Some(rev) => Ok(Some(rev)),
            None => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS upload response for file {project}/{package}/{filename}"),
            )),
        }
    }

    /// Upload file `filename` with binary `content` into package
    /// `package` in project `project` on OBS (`PUT
    /// /source/<project>/<package>/<filename>`). The byte counterpart
    /// of [`ObsClient::upload_file`]: same validation, same dry-run
    /// guard, same revision-document success — but the content is
    /// bytes, not text, so a binary file (a tarball, an RPM) uploads
    /// instead of failing the UTF-8 check a text upload would hit.
    /// Binary content is why this exists: the cross-instance copy
    /// downloads each file as bytes and uploads it the same way.
    /// Returns the new revision number, like `upload_file`.
    pub fn upload_file_bytes(
        &self,
        project: &str,
        package: &str,
        filename: &str,
        content: &[u8],
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<Option<u64>, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(filename) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {filename:?}"),
            ));
        }
        // A maintained product is never written into directly: the
        // refusal runs before the dry-run plan, so the plan refuses
        // an upload the live path would refuse.
        refuse_maintained_product_target(
            self,
            project,
            "upload-file",
            dry_run,
            GuardRoute::ServerMediated,
        )?;
        // The opt-in devel-project guard, like the refusal above:
        // off by default (`GEECTL_GUARD_DEVEL_WRITES=1` opts in),
        // `--force` bypasses it.
        refuse_devel_project_target(self, project, package, "upload-file", bypass)?;
        self.upload_file_bytes_unchecked(project, package, filename, content, dry_run, bypass)
    }

    /// Upload file `filename` with binary `content` into package
    /// `package` in project `project`, without the guards: an
    /// internal step — the cross-instance copy uploads each file
    /// after its top-level guards already cleared the same
    /// (project, package) with the same force — not a public
    /// operation, so the caller owns the guards. Same dry-run
    /// guard, credentials check, and revision-document success
    /// as [`ObsClient::upload_file_bytes`], minus the two guard
    /// reads: without this the copy would re-run both guards per
    /// file, N+1 attribute lookups for one copy. The filename is
    /// validated here — a listing entry such as `_meta` must never
    /// reach the PUT — while the project and package names are the
    /// caller's, already validated.
    pub(crate) fn upload_file_bytes_unchecked(
        &self,
        project: &str,
        package: &str,
        filename: &str,
        content: &[u8],
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<Option<u64>, GeectlError> {
        if !valid_obs_filename(filename) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {filename:?}"),
            ));
        }
        // plan and nothing is uploaded — not even the credentials
        // check runs. Without this, a dry-run caller invoking upload
        // directly would mutate the server.
        if !dry_run.allow(&format!(
            "upload file {project}/{package}/{filename}{} (unverified: dry-run does not check the package exists)",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(None);
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot upload a file without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(&self.base, &["source", project, package, filename], &[]);
        let body = self.http.put_bytes(&url, content, &self.credentials)?;
        match parse_revision(&body) {
            Some(rev) => Ok(Some(rev)),
            None => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS upload response for file {project}/{package}/{filename}"),
            )),
        }
    }

    /// Stage file `filename` into package `package` in project
    /// `project` without creating a revision (`PUT
    /// /source/<project>/<package>/<filename>?rev=repository`).
    /// The staged file waits in the file store until a
    /// `commitfilelist` final pass creates exactly one revision
    /// from the full file list. The text counterpart of
    /// [`ObsClient::put_file_staged_bytes`]: same validation, same
    /// dry-run guard, same staged answer — but the content is text.
    /// Returns `Some(())` live, `None` in dry-run. Success is the
    /// backend's `<revision rev="repository">` document, not a
    /// `<status code="ok"/>`: any other body is a server error,
    /// never success.
    pub fn put_file_staged(
        &self,
        project: &str,
        package: &str,
        filename: &str,
        content: &str,
        dry_run: &DryRun,
    ) -> Result<Option<()>, GeectlError> {
        self.put_file_staged_inner(project, package, filename, dry_run, |url| {
            self.http.put_file(url, content, &self.credentials)
        })
    }

    /// Stage file `filename` with binary `content` without creating
    /// a revision. The byte counterpart of
    /// [`ObsClient::put_file_staged`]: same validation, same dry-run
    /// guard, same staged answer — but the content is bytes, so a
    /// binary file (a tarball) stages instead of failing the UTF-8
    /// check a text stage would hit.
    pub fn put_file_staged_bytes(
        &self,
        project: &str,
        package: &str,
        filename: &str,
        content: &[u8],
        dry_run: &DryRun,
    ) -> Result<Option<()>, GeectlError> {
        self.put_file_staged_inner(project, package, filename, dry_run, |url| {
            self.http.put_bytes(url, content, &self.credentials)
        })
    }

    /// The shared staged-PUT: validation, the dry-run guard, the
    /// credentials check, the `?rev=repository` PUT, and the staged
    /// answer check. The caller supplies only the PUT itself (text
    /// or bytes).
    fn put_file_staged_inner(
        &self,
        project: &str,
        package: &str,
        filename: &str,
        dry_run: &DryRun,
        put: impl FnOnce(&str) -> Result<String, GeectlError>,
    ) -> Result<Option<()>, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(filename) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {filename:?}"),
            ));
        }
        // The dry-run guard: in dry-run the stage is recorded in the
        // plan and nothing is staged — not even the credentials
        // check runs. Without this, a dry-run caller invoking the
        // stage directly would mutate the server.
        if !dry_run.allow(&format!(
            "stage file {project}/{package}/{filename} (rev=repository)"
        )) {
            return Ok(None);
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot stage a file without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(
            &self.base,
            &["source", project, package, filename],
            &[("rev", "repository")],
        );
        let body = put(&url)?;
        if staged_revision_ok(&body) {
            Ok(Some(()))
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS staged-upload response for file {project}/{package}/{filename}"
                ),
            ))
        }
    }

    /// Send the file list for package `package` in project
    /// `project` (`POST /source/<project>/<package>?cmd=
    /// commitfilelist`): the commit-protocol call. The body is the
    /// full file list (`<directory>` with one `<entry>` per file,
    /// name + md5, sorted by name); the answer is the missing list,
    /// the sha256 challenge, or the new revision — see
    /// [`CommitFilelistResponse`]. The caller drives the sequence:
    /// validate pass (`withvalidate=1`), answer a sha256 challenge
    /// by resending with `hash="sha256:..."`, stage the missing
    /// files, final pass. A validate pass with nothing missing
    /// commits: the answer then carries the landed revision and no
    /// final pass runs. The final pass reports files still missing
    /// instead of committing, so a stage that raced is retried
    /// (bounded). Returns `None` in dry-run. The user defaults to
    /// the OBS Basic username on the client.
    pub fn commit_filelist(
        &self,
        project: &str,
        package: &str,
        files: &[CommitFileEntry],
        options: &CommitFilelistOptions,
        dry_run: &DryRun,
    ) -> Result<Option<CommitFilelistResponse>, GeectlError> {
        validate_project_package(project, package)?;
        for file in files {
            if !valid_obs_filename(&file.name) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS filename: {:?} ", file.name),
                ));
            }
        }
        // The dry-run guard answers before the method's internal
        // credentials check: in dry-run the call is recorded in the
        // plan and nothing is sent.
        if !dry_run.allow(&format!("commit file list for {project}/{package}")) {
            return Ok(None);
        }
        // Authentication is checked independently of the recorded
        // username: an explicit file-list user names the commit, it
        // does not authenticate it - without usable HTTP credentials
        // the POST would go out unauthenticated.
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "cannot commit a file list without OBS credentials {OBS_CREDENTIALS_HINT}; configure a username/password pair, or configure a Bearer token and set the file-list user — for the selected credential scope, an API key takes precedence over a Basic pair"
                ),
            ));
        }
        // Resolve the credential variant exhaustively before the
        // file-list user override: the typed refusal must cover
        // the explicit-username path too, even if `has_auth()`
        // changes and one of the refused variants reaches this
        // match. The override below only picks which username
        // names the commit; it never decides whether the
        // credentials can authenticate it.
        let credential_username = match &self.credentials {
            Credentials::Basic { username, .. } => Some(username.clone()),
            // A Bearer token authenticates but names no user: the
            // missing input is the username, not the credential, so
            // it resolves to no username here and the ConfigError
            // below fires only when no explicit file-list user
            // names the commit either.
            Credentials::Bearer { .. } => None,
            // `None` and `SshKey` are refused by the `has_auth()`
            // check above, so neither reaches this match today,
            // but they are matched explicitly, not by a wildcard,
            // so adding a credential variant fails compilation
            // here instead of reaching a catch-all at runtime.
            // The refusal stays a typed MissingCredentials error
            // even if the authentication predicate changes and
            // one of them reaches this match — including on the
            // explicit-username path.
            Credentials::None => {
                return Err(GeectlError::new(
                    ErrorKind::MissingCredentials,
                    format!(
                        "cannot commit a file list without OBS credentials {OBS_CREDENTIALS_HINT}; configure a username/password pair, or configure a Bearer token and set the file-list user — for the selected credential scope, an API key takes precedence over a Basic pair"
                    ),
                ));
            }
            Credentials::SshKey { .. } => {
                return Err(GeectlError::new(
                    ErrorKind::MissingCredentials,
                    "cannot commit a file list with an SSH key: OBS accepts Basic credentials or a Bearer token; an SSH key cannot authenticate an HTTP request",
                ));
            }
        };
        // The explicit file-list user names the commit; otherwise
        // the Basic username does. A Bearer token with no explicit
        // user is the missing-username case, not a missing
        // credential, so this stays a ConfigError per the
        // MissingCredentials boundary in error.rs.
        let user = match (&options.user, credential_username) {
            (Some(user), _) => user.clone(),
            (None, Some(username)) => username,
            (None, None) => {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    "cannot commit a file list with a Bearer token: the commit records a username and the token carries none — set the file-list user, or unset the OBS API key first, then use a username/password pair (GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE)",
                ));
            }
        };
        let mut sorted: Vec<&CommitFileEntry> = files.iter().collect();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        let mut body = String::from("<directory>");
        for file in sorted {
            body.push_str(&format!(
                "<entry name=\"{}\" md5=\"{}\"",
                xml_escape(&file.name),
                xml_escape(&file.md5)
            ));
            if let Some(sha256) = &file.sha256 {
                body.push_str(&format!(" hash=\"sha256:{}\"", xml_escape(sha256)));
            }
            body.push_str(" />");
        }
        body.push_str("</directory>");
        let mut query: Vec<(&str, &str)> = vec![("cmd", "commitfilelist")];
        let comment = options.comment.as_str();
        query.push(("comment", comment));
        query.push(("user", &user));
        if options.validate {
            query.push(("withvalidate", "1"));
        }
        if options.keeplink {
            query.push(("keeplink", "1"));
        }
        let linkrev;
        if let Some(linkrev_value) = &options.linkrev {
            linkrev = linkrev_value.clone();
            query.push(("linkrev", &linkrev));
        }
        if options.repairlink {
            query.push(("repairlink", "1"));
        }
        if options.noservice {
            query.push(("noservice", "1"));
        }
        let url = build_url(&self.base, &["source", project, package], &query);
        let response = self.http.post(&url, &body, &self.credentials)?;
        parse_commitfilelist_response(&response).map(Some)
    }

    /// Read the revision of package `package` in project `project`
    /// (`GET /source/<project>/<package>`), with the client's
    /// credentials: the public access check cannot see a private
    /// package, so a caller that must read a target the acting user
    /// can see reads here. Requires credentials: the read sends
    /// the client's credentials.
    pub(crate) fn directory_rev(
        &self,
        project: &str,
        package: &str,
    ) -> Result<DirectoryRev, GeectlError> {
        validate_project_package(project, package)?;
        let url = build_url(&self.base, &["source", project, package], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_directory_rev(&body)
    }

    /// Read the revision of package `package` in project `project`
    /// (`GET /source/<project>/<package>`) plus the expanded
    /// md5s the listing carries: the linkinfo's `xsrcmd5` and the
    /// serviceinfo's `xsrcmd5`/`lsrcmd5`. A link pins its expanded
    /// srcmd5, a server-side _service its result's, so a pin that
    /// is one of those compares fresh in the one call instead of
    /// falling through to the file-set comparison. Requires
    /// credentials: the read sends the client's credentials.
    pub(crate) fn directory_rev_with_expanded(
        &self,
        project: &str,
        package: &str,
    ) -> Result<(DirectoryRev, Vec<String>), GeectlError> {
        validate_project_package(project, package)?;
        let url = build_url(&self.base, &["source", project, package], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let rev = parse_directory_rev(&body)?;
        let mut expanded = Vec::new();
        if let Some(link) = parse_linkinfo(&body)?
            && let Some(xsrcmd5) = link.xsrcmd5
        {
            expanded.push(xsrcmd5);
        }
        if let Some(service) = parse_directory(&body)?.serviceinfo {
            if let Some(xsrcmd5) = service.xsrcmd5 {
                expanded.push(xsrcmd5);
            }
            if let Some(lsrcmd5) = service.lsrcmd5 {
                expanded.push(lsrcmd5);
            }
        }
        Ok((rev, expanded))
    }

    /// List the files of package `package` in project `project` at
    /// revision `rev` (`GET /source/<project>/<package>?rev=…`):
    /// the revision-carrying form of
    /// [`ObsClient::directory_listing`], for reading a pinned base.
    /// `None` reads the latest revision. Returns the listing plus
    /// the revision triple (`rev`, `vrev`, `srcmd5`) from the same
    /// body, so the caller pins the base without a second read.
    /// Requires credentials; without them the read fails before
    /// any request.
    pub(crate) fn directory_listing_rev(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<(DirectoryListing, DirectoryRev), GeectlError> {
        validate_project_package(project, package)?;
        assert_obs_revision(rev)?;
        let mut query: Vec<(&str, &str)> = Vec::new();
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        let url = build_url(&self.base, &["source", project, package], &query);
        let body = self.http.get_with(&url, &self.credentials)?;
        let listing = parse_directory(&body)?;
        let rev = parse_directory_rev(&body)?;
        Ok((listing, rev))
    }

    /// List the expanded files of package `package` in project
    /// `project` at revision `rev` (`GET
    /// /source/<project>/<package>?expand=1[&rev=...]`): the
    /// link-expanded form of
    /// [`ObsClient::directory_listing_rev`], for comparing a pinned
    /// revision's files with the current ones. `None` reads the
    /// latest revision. Requires credentials: the read sends the
    /// client's credentials. The `rev`
    /// is a revision number or a srcmd5; a git SHA is refused,
    /// never sent as `?rev=`.
    pub(crate) fn directory_listing_expanded_rev(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<DirectoryListing, GeectlError> {
        validate_project_package(project, package)?;
        assert_obs_revision(rev)?;
        let mut query: Vec<(&str, &str)> = vec![("expand", "1")];
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        self.authed_directory_listing(project, package, &query)
    }

    /// List the files of package `package` in project `project` with
    /// the link expanded (`GET /source/<project>/<package>?expand=1`):
    /// the expanded form of [`ObsClient::directory_listing`], for
    /// the `pull` read. Returns the listing plus the revision triple
    /// (`rev`, `vrev`, `srcmd5`) from the same body, so the caller
    /// pins the expanded revision without a second read. The authed
    /// source route: the expand read is a working-copy operation, and
    /// the caller holds credentials.
    pub(crate) fn directory_listing_expanded(
        &self,
        project: &str,
        package: &str,
    ) -> Result<(DirectoryListing, DirectoryRev), GeectlError> {
        validate_project_package(project, package)?;
        let url = build_url(
            &self.base,
            &["source", project, package],
            &[("expand", "1")],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let listing = parse_directory(&body)?;
        let rev = parse_directory_rev(&body)?;
        Ok((listing, rev))
    }

    /// GET an authenticated directory listing (`/source/...`) and
    /// parse it, with `query` passed verbatim (`?rev=`,
    /// `?deleted=1`). The authed source endpoints resolve the
    /// `_project` (and `_pattern`) pseudo-packages via the project,
    /// where the public routes cannot address them at all: the
    /// public access check looks up a Package row, and `_project`
    /// is not one. A deleted package is the same class: it is no
    /// longer a Package row, so the public route 404s it.
    pub(crate) fn authed_directory_listing(
        &self,
        project: &str,
        package: &str,
        query: &[(&str, &str)],
    ) -> Result<DirectoryListing, GeectlError> {
        validate_project_package(project, package)?;
        let url = build_url(&self.base, &["source", project, package], query);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_directory(&body)
    }

    /// Read file `file` of package `package` in project `project`
    /// (`GET /source/<project>/<package>/<file>`), optionally
    /// at revision `rev` (`?rev=N` for a number, `?rev=<srcmd5>` for
    /// the revision carrying that hash — the backend resolves the
    /// hash). Requires credentials; without them the read fails
    /// before any request. A missing file is an
    /// error, never an empty string. A `.changes` file transcodes
    /// instead of failing on legacy bytes, a `.spec` file reads
    /// lossy; any other file stays strict.
    pub fn cat(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(file) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {file:?}"),
            ));
        }
        assert_obs_revision(rev.as_ref())?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("reading a package file requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let mut query: Vec<(&str, &str)> = Vec::new();
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        let url = build_url(&self.base, &["source", project, package, file], &query);
        self.cat_text(&url, file, &self.credentials)
    }

    /// Read the file at `url` with `credentials`, decoding by
    /// suffix: a `.changes` file transcodes legacy bytes, a `.spec`
    /// file reads lossy, any other file stays strict. Both file
    /// reads share it, so a base file decodes the same whichever
    /// of them fetched it.
    fn cat_text(
        &self,
        url: &str,
        file: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        if has_suffix_ci(file, ".changes") {
            let bytes = self.http.get_bytes(url, credentials)?;
            Ok(decode_legacy_text(&bytes))
        } else if has_suffix_ci(file, ".spec") {
            let bytes = self.http.get_bytes(url, credentials)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        } else {
            self.http.get_with(url, credentials)
        }
    }

    /// The commit the OBS side synced a git-backed package to, as
    /// sync state: `Some(sha)` when the sync record names one,
    /// `None` when it names none. The `_scmsync.obsinfo` filename
    /// and its `commit:` field stay in this layer: callers poll
    /// sync state, never an OBS-internal file. A missing or
    /// unreadable sync record is an error, never `None` — the
    /// caller keeps the last failure for the timeout.
    pub(crate) fn scmsync_commit(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<String>, GeectlError> {
        let body = self.cat(project, package, "_scmsync.obsinfo", None)?;
        Ok(parse_obsinfo_commit(&body))
    }

    /// Read file `file` of package `package` in project `project`
    /// as raw bytes (`GET /source/<project>/<package>/<file>`),
    /// optionally at revision `rev`. The byte twin of `cat`: same
    /// validation, same URL — but no UTF-8 check, so a legacy-encoded
    /// `.changes` file reads instead of erroring ("response body is
    /// not valid UTF-8"). Requires credentials: the read sends the
    /// client's credentials. A missing
    /// file is an error, never empty bytes.
    pub fn cat_bytes(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
    ) -> Result<Vec<u8>, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(file) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {file:?}"),
            ));
        }
        assert_obs_revision(rev.as_ref())?;
        let mut query: Vec<(&str, &str)> = Vec::new();
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        let url = build_url(&self.base, &["source", project, package, file], &query);
        self.http.get_bytes(&url, &self.credentials)
    }

    /// Read file `file` of package `package` in project `project`
    /// as raw bytes with a `max_bytes` byte cap (`GET
    /// /source/<project>/<package>/<file>` with a `Range:
    /// bytes=0-{max_bytes}` header), optionally at revision `rev`.
    /// The ranged counterpart of [`ObsClient::cat_bytes`]: same
    /// validation, same route, same URL — but the read is
    /// bounded, so a file larger than the cap refuses with
    /// [`ErrorKind::ContentTooLarge`] instead of filling memory.
    /// No UTF-8 check, so the caller decides the decoding — a
    /// partial file is still bytes. The cap must be between 1 and
    /// the transport limit (`MAX_BODY_BYTES`); anything else is an
    /// [`ErrorKind::InvalidInput`].
    pub fn cat_bytes_capped(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(file) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {file:?}"),
            ));
        }
        assert_obs_revision(rev.as_ref())?;
        if max_bytes == 0 || max_bytes > crate::http::MAX_BODY_BYTES {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "byte cap must be between 1 and {}",
                    crate::http::MAX_BODY_BYTES
                ),
            ));
        }
        let mut query: Vec<(&str, &str)> = Vec::new();
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        let url = build_url(&self.base, &["source", project, package, file], &query);
        let range = format!("bytes=0-{max_bytes}");
        self.http
            .get_bytes_with_headers(&url, &self.credentials, &[("Range", &range)], max_bytes)
            .map_err(|e| {
                if e.kind() == ErrorKind::ContentTooLarge {
                    e.with_context(format!(
                        "file {project}/{package}/{file} exceeds the {max_bytes}-byte cap"
                    ))
                } else {
                    e
                }
            })
    }

    /// Read file `file` of package `package` in project `project`
    /// via the authenticated source endpoint
    /// (`GET /source/<project>/<package>/<file>`). Same `_project`
    /// reason as `authed_directory_listing`: the public file route
    /// cannot address the pseudo-package. A missing file is an
    /// error, never an empty string. No revision parameter: the
    /// service read needs none. The decoding matches [`ObsClient::cat`]:
    /// a `.changes` file transcodes legacy bytes, a `.spec` file
    /// reads lossy — a Latin-1 base file refuses on neither route.
    pub(crate) fn authed_cat(
        &self,
        project: &str,
        package: &str,
        file: &str,
    ) -> Result<String, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(file) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {file:?}"),
            ));
        }
        let url = build_url(&self.base, &["source", project, package, file], &[]);
        self.cat_text(&url, file, &self.credentials)
    }

    /// Read file `file` of package `package` in project `project`
    /// with the link expanded (`GET
    /// /source/<project>/<package>/<file>?expand=1[&rev=...]`): the text
    /// counterpart of
    /// [`ObsClient::download_source_expanded_to_file`], for reading a
    /// file of the effective file set — a linked package's spec lives
    /// in its link target, and the plain file routes 404 on the link
    /// path. Requires credentials; without them the read fails
    /// before any request. Same validation and `?rev=` forms as [`ObsClient::cat`]:
    /// a revision number or a srcmd5 ([`RevisionSpec`]), passed
    /// verbatim; a git SHA is refused, never sent as `?rev=`. A
    /// missing file is an error, never an empty string. A `.changes`
    /// file transcodes instead of failing on legacy bytes; a `.spec`
    /// file lossy-decodes, like the plain read — the two reads agree
    /// on the same bytes; any other file stays strict.
    pub(crate) fn cat_expanded(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(file) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {file:?}"),
            ));
        }
        assert_obs_revision(rev.as_ref())?;
        let mut query: Vec<(&str, &str)> = vec![("expand", "1")];
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        let url = build_url(&self.base, &["source", project, package, file], &query);
        if has_suffix_ci(file, ".changes") {
            let bytes = self.http.get_bytes(&url, &self.credentials)?;
            Ok(decode_legacy_text(&bytes))
        } else if has_suffix_ci(file, ".spec") {
            // The plain read lossy-decodes a `.spec` the same way:
            // the expanded read must agree with it on the same
            // bytes, or the validators and the diffs disagree about
            // what the spec says.
            let bytes = self.http.get_bytes(&url, &self.credentials)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        } else {
            self.http.get_with(&url, &self.credentials)
        }
    }

    /// Download file `file` of package `package` in project `project`
    /// (`GET /source/<project>/<package>/<file>`), streaming
    /// the body to `dest` instead of buffering it: the binary
    /// counterpart of [`ObsClient::cat`], without the transport's
    /// 100 MiB body cap and without the UTF-8 check, so a source
    /// tarball downloads instead of failing. Same validation and
    /// `?rev=` forms as `cat`: a revision number or a srcmd5
    /// ([`RevisionSpec`]), passed verbatim. Requires credentials:
    /// the download sends the client's credentials. The file
    /// is created exclusively, and a failure mid-stream leaves a
    /// partial file for the caller to delete. Returns the bytes written.
    pub fn download_source_to_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&RevisionSpec>,
        dest: &Path,
    ) -> Result<u64, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(file) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {file:?}"),
            ));
        }
        assert_obs_revision(rev)?;
        let mut query: Vec<(&str, &str)> = Vec::new();
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        let url = build_url(&self.base, &["source", project, package, file], &query);
        self.http.get_to_file(&url, &self.credentials, dest)
    }

    /// Download file `file` of package `package` in project `project`
    /// through the link expansion
    /// (`GET /source/<project>/<package>/<file>?expand=1`), streaming
    /// the body to `dest` instead of buffering it: the expanded
    /// counterpart of [`ObsClient::download_source_to_file`]. The
    /// public file route serves only the package's own files, so a
    /// pull of a linked package downloads through the authenticated
    /// source endpoint, which resolves the link for the file read.
    /// Same validation and `?rev=` forms as
    /// `download_source_to_file`. Returns the bytes written.
    pub(crate) fn download_source_expanded_to_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&RevisionSpec>,
        dest: &Path,
    ) -> Result<u64, GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename(file) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS filename: {file:?}"),
            ));
        }
        assert_obs_revision(rev)?;
        let mut query: Vec<(&str, &str)> = vec![("expand", "1")];
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        let url = build_url(&self.base, &["source", project, package, file], &query);
        self.http.get_to_file(&url, &self.credentials, dest)
    }

    /// Download file `file` of package `package` in project `project`
    /// through the route the `expanded` flag selects: the
    /// authenticated expanded download for a linked package's
    /// effective file set, the plain authenticated download
    /// otherwise. Same validation and `?rev=` forms as
    /// the twins. Returns the bytes written.
    pub(crate) fn download_source_routed_to_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&RevisionSpec>,
        dest: &Path,
        expanded: bool,
    ) -> Result<u64, GeectlError> {
        if expanded {
            self.download_source_expanded_to_file(project, package, file, rev, dest)
        } else {
            self.download_source_to_file(project, package, file, rev, dest)
        }
    }

    /// GET a directory listing, optionally at revision `rev`
    /// (`?rev=N` for a number, `?rev=<srcmd5>` for the revision
    /// carrying that hash), and optionally including deleted files
    /// (`?deleted=1` — the listing of a deleted package, for
    /// asking whether a project ever held it), and parse it,
    /// returning the full listing: files, link target, and service
    /// state. Requires credentials: the read sends the client's
    /// credentials — only a deleted listing fails closed without
    /// them. Shared by the listing readers
    /// that need more
    /// than the file entries ([`ObsClient::service_state`]).
    pub(crate) fn directory_listing(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
        include_deleted: bool,
    ) -> Result<DirectoryListing, GeectlError> {
        validate_project_package(project, package)?;
        assert_obs_revision(rev)?;
        let mut query: Vec<(&str, &str)> = Vec::new();
        let rev_text;
        if let Some(rev) = rev {
            rev_text = rev.to_string();
            query.push(("rev", &rev_text));
        }
        if include_deleted {
            if !self.has_auth() {
                return Err(GeectlError::new(
                    ErrorKind::MissingCredentials,
                    format!(
                        "cannot list deleted files of package {project}/{package} without OBS credentials {OBS_CREDENTIALS_HINT}"
                    ),
                ));
            }
            query.push(("deleted", "1"));
        }
        self.authed_directory_listing(project, package, &query)
    }

    /// List the files of package `package` in project `project`
    /// (`GET /source/<project>/<package>`),
    /// optionally at revision `rev` (`?rev=N` for a number,
    /// `?rev=<srcmd5>` for
    /// the revision carrying that hash — the backend resolves the
    /// hash), and optionally including deleted files
    /// (`include_deleted` sends `?deleted=1`: the listing of a
    /// deleted package, for asking whether a project ever held it).
    /// An authenticated read with the client's credentials. The
    /// listing carries each
    /// file's name, size, modification time, and md5, in server
    /// order, and the listing's `srcmd5`: the expanded revision
    /// the entries belong to, the stable tree identity a caller
    /// stamps the listing with.
    pub fn list_files(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
        include_deleted: bool,
    ) -> Result<DirectoryListing, GeectlError> {
        self.directory_listing(project, package, rev, include_deleted)
    }

    /// List the packages of project `project` (`GET
    /// /source/<project>`), with the client's credentials: the
    /// listing sees the project's real packages, including
    /// embargoed incidents the public access check cannot see.
    /// Multibuild flavors (`pkg:flavor1`, `pkg:flavor2`) are separate
    /// entries, exactly as the listing carries them.
    pub fn list_packages(&self, project: &str) -> Result<Vec<String>, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        let url = build_url(&self.base, &["source", project], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        Ok(parse_directory(&body)?
            .entries
            .into_iter()
            .map(|entry| entry.name)
            .collect())
    }

    /// List the top-level projects (`GET /source`): the names of
    /// every project on the server, sorted. The top-level listing
    /// has no public route, so the read uses the client's
    /// credentials (whatever they are — no fail-closed pre-check: a
    /// client without credentials gets the server's 401 as an error,
    /// like any other authenticated read).
    pub fn list_projects(&self) -> Result<Vec<String>, GeectlError> {
        let url = build_url(&self.base, &["source"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut names: Vec<String> = parse_directory(&body)?
            .entries
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        names.sort();
        Ok(names)
    }

    /// Read the history of package `package` in project `project`
    /// (`GET /source/<project>/<package>/_history`), optionally
    /// restricted to `range` and to the newest `limit` entries. The
    /// read uses the client's credentials (whatever they are — no
    /// fail-closed pre-check: a
    /// client without credentials gets the server's 401 as an error,
    /// like any other authenticated read). Entries come back newest
    /// first: the server lists them oldest first, so the log is
    /// reversed before it is returned; a range filter preserves the
    /// newest-first order. A limit of 0 is an error: it is rejected
    /// before any request is sent. Without a range the limit
    /// rides the request (`_history?limit=N`), so the server sends
    /// only the newest entries; with a range the filter needs the
    /// full history, so the limit truncates the ranged result.
    pub fn package_log(
        &self,
        project: &str,
        package: &str,
        range: Option<&RevisionRange>,
        limit: Option<u32>,
    ) -> Result<Vec<HistoryEntry>, GeectlError> {
        validate_project_package(project, package)?;
        if limit == Some(0) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "invalid limit: 0".to_string(),
            ));
        }
        // Without a range the limit rides the request, so the server
        // sends only the newest entries; with a range the filter
        // needs the full history, so the limit truncates the ranged
        // result instead (below).
        let limit_text = if range.is_none() {
            limit.map(|n| n.to_string())
        } else {
            None
        };
        let mut query: Vec<(&str, &str)> = Vec::new();
        if let Some(limit) = &limit_text {
            query.push(("limit", limit));
        }
        let url = build_url(
            &self.base,
            &["source", project, package, "_history"],
            &query,
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let entries = parse_history(&body)?;
        let mut entries = match range {
            None => entries,
            Some(range) => filter_history(entries, range)?,
        };
        // The server lists oldest first; a log reads newest first.
        entries.reverse();
        // The server already limited the read without a range; the
        // truncate enforces the same bound on the ranged result (and
        // on a server that ignores the query).
        if let Some(limit) = limit {
            entries.truncate(limit as usize);
        }
        Ok(entries)
    }

    /// Resolve a source md5 to the (revision, md5) of its single history entry.
    /// Reads the full history through the authenticated route, like
    /// `package_log`: the public route 404s a hidden package, and a
    /// `?rev` filter would bound the scan the no/more-than-one claims
    /// are made over. The md5 is normalized to lowercase, like
    /// `RevisionSpec::parse`.
    pub(crate) fn resolve_md5_to_rev(
        &self,
        project: &str,
        package: &str,
        md5: &str,
    ) -> Result<(u64, String), GeectlError> {
        validate_project_package(project, package)?;
        let md5 = md5.to_ascii_lowercase();
        if !is_md5(&md5) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid source md5: {md5:?}"),
            ));
        }
        let url = build_url(&self.base, &["source", project, package, "_history"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let entries = parse_history(&body)?;
        let mut matches = entries.into_iter().filter(|entry| {
            entry
                .srcmd5
                .as_deref()
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(&md5))
        });
        let Some(entry) = matches.next() else {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("no revision of {project}/{package} carries source md5 {md5}"),
            ));
        };
        if matches.next().is_some() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("more than one revision of {project}/{package} carries source md5 {md5}"),
            ));
        }
        if entry.rev == 0 {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the history entry for source md5 {md5} in {project}/{package} carries revision 0"
                ),
            ));
        }
        let srcmd5 = entry.srcmd5.clone().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "revision {} of {project}/{package} carries no source md5",
                    entry.rev
                ),
            )
        })?;
        Ok((entry.rev, srcmd5))
    }

    /// The per-file diff of revision `rev` of package `package` in
    /// project `project` against the previous revision: the files
    /// added, modified, or deleted, each with a unified diff.
    /// Revision 1 of an existing package has no previous revision, so
    /// its patch is empty; revision 1 of a package that does not
    /// exist is an error, not an empty patch.
    /// File contents are read as bytes: a text file diffs as a
    /// unified diff, and a file whose bytes are not valid UTF-8 is
    /// listed binary (`binary: true`) with the md5 and size the
    /// listing carries (the new side's for an added or modified file,
    /// the old side's for a deleted one) and no diff — a version bump
    /// that swaps a tarball no longer fails the call. A `.changes`
    /// file transcodes legacy bytes instead of reading binary, as
    /// `cat` does. Added and deleted files always appear; a modified
    /// file appears only when its contents actually differ.
    ///
    /// Cost: the patch is one sequential fan-out — two file listings,
    /// then one file read per added or deleted file and two per
    /// changed file, with no concurrency bound and no cap: the client
    /// is synchronous (`&dyn HttpClient` carries no `Sync` bound, and
    /// the test fake is `RefCell`-based), so the fan-out cannot be
    /// parallelized without a transport refactor. A package with many
    /// changed files is that many sequential round-trips. Each item
    /// still fails closed: the first failed read aborts the whole
    /// patch with its error, never a partial list.
    pub fn revision_patch(
        &self,
        project: &str,
        package: &str,
        rev: u64,
    ) -> Result<RevisionPatch, GeectlError> {
        validate_project_package(project, package)?;
        // The one revision guard, not a local copy of it: the wording changes in one place instead of once per leaf.
        assert_obs_revision(Some(&RevisionSpec::Rev(rev)))?;
        if rev == 1 {
            // Revision 1 has no previous revision, so its patch is
            // empty — but only once the package is known to exist: a
            // bare short-circuit would also report an empty patch
            // for a package that is not there at all.
            self.list_files(project, package, Some(&RevisionSpec::Rev(1)), false)?;
            return Ok(RevisionPatch {
                rev,
                files: Vec::new(),
            });
        }
        let new_files = self
            .list_files(project, package, Some(&RevisionSpec::Rev(rev)), false)?
            .entries;
        let old_files = self
            .list_files(project, package, Some(&RevisionSpec::Rev(rev - 1)), false)?
            .entries;
        let mut patches = Vec::new();
        for new in &new_files {
            match old_files.iter().find(|old| old.name == new.name) {
                None => {
                    // Added: the whole file is new.
                    let bytes =
                        self.cat_bytes(project, package, &new.name, Some(RevisionSpec::Rev(rev)))?;
                    if let Some(patch) = file_patch_from_bytes(&new.name, None, Some((new, &bytes)))
                    {
                        patches.push(patch);
                    }
                }
                Some(old) if old.md5 != new.md5 => {
                    let old_bytes = self.cat_bytes(
                        project,
                        package,
                        &new.name,
                        Some(RevisionSpec::Rev(rev - 1)),
                    )?;
                    let new_bytes =
                        self.cat_bytes(project, package, &new.name, Some(RevisionSpec::Rev(rev)))?;
                    if let Some(patch) = file_patch_from_bytes(
                        &new.name,
                        Some((old, &old_bytes)),
                        Some((new, &new_bytes)),
                    ) {
                        patches.push(patch);
                    }
                }
                Some(_) => {}
            }
        }
        for old in &old_files {
            if !new_files.iter().any(|new| new.name == old.name) {
                let bytes = self.cat_bytes(
                    project,
                    package,
                    &old.name,
                    Some(RevisionSpec::Rev(rev - 1)),
                )?;
                if let Some(patch) = file_patch_from_bytes(&old.name, Some((old, &bytes)), None) {
                    patches.push(patch);
                }
            }
        }
        patches.sort_by(|a, b| a.filename.cmp(&b.filename));
        Ok(RevisionPatch {
            rev,
            files: patches,
        })
    }

    /// Read the meta of project `project` with the client's
    /// credentials (`GET /source/<project>/_meta`). A 404 here
    /// means the project really is missing for this caller: the
    /// read answers 404 for a project that exists but is hidden
    /// (access-disabled) only when the caller cannot see it, so a
    /// create-if-missing caller never PUTs bare meta over it. The
    /// response is the full meta, including the `<scmsync>`
    /// element when the project is git-backed. Requires credentials;
    /// without them the read fails before any request.
    pub fn project_meta(&self, project: &str) -> Result<ProjectMeta, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("reading project meta requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(&self.base, &["source", project, "_meta"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_project_meta(&body)
    }

    /// Read the meta of package `package` in project `project`
    /// with the client's credentials (`GET
    /// /source/<project>/<package>/_meta`). The meta carries the
    /// title, description, url, releasename, devel project and
    /// package, persons, and groups — the same operation regardless
    /// of whether the package is a plain package or a git-backed
    /// one. A 404 here means the package really is missing for this
    /// caller. The response is the full meta, including the
    /// `<scmsync>` element when the package is git-backed.
    /// Requires credentials; without them the read fails before
    /// any request.
    pub fn package_meta(&self, project: &str, package: &str) -> Result<PackageMeta, GeectlError> {
        validate_project_package(project, package)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("reading package meta requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_package_meta(&body)
    }

    /// The scmsync URL a package is synced from, if it is
    /// git-backed: the package meta's `<scmsync>` when the caller
    /// already read one, else the `_scmsync.obsinfo` `url` +
    /// `revision` — Factory packages carry no `<scmsync>` in
    /// meta, so meta-only detection misses them. The meta read
    /// stays the caller's own (its hidden-404 handling
    /// requires the authenticated read); only the obsinfo read is
    /// added here, through the authenticated read. Detection
    /// still needs the caller's meta read to succeed first, so a
    /// caller that cannot read a hidden package's meta still
    /// misses it at that read — the obsinfo read only helps once
    /// the meta read succeeded.
    /// A blank
    /// meta value counts as none. A missing obsinfo is `None`,
    /// not an error; a present one without a usable
    /// `url`/`revision` is a server error — a malformed record
    /// must fail closed, never read as "not git-backed". Any
    /// other read error propagates.
    pub fn package_scmsync(
        &self,
        meta_scmsync: Option<String>,
        project: &str,
        package: &str,
    ) -> Result<Option<String>, GeectlError> {
        Ok(self
            .package_scmsync_with_obsinfo(meta_scmsync, project, package)?
            .map(|(url, _)| url))
    }

    /// The scmsync URL a package is synced from, plus the raw
    /// `_scmsync.obsinfo` body when the URL came from that file:
    /// callers that also need the file's `commit:` line (the
    /// filing-path freshness check) reuse the body instead of
    /// reading the file a second time. `None` for the body when
    /// the URL came from the meta. `None` overall when neither
    /// the meta nor the obsinfo carries a URL — a present
    /// obsinfo without a usable `url`/`revision` is a server
    /// error, not `None`. The obsinfo read takes the authenticated
    /// route, through the shared helper.
    pub(crate) fn package_scmsync_with_obsinfo(
        &self,
        meta_scmsync: Option<String>,
        project: &str,
        package: &str,
    ) -> Result<Option<(String, Option<String>)>, GeectlError> {
        match meta_scmsync {
            Some(url) if !url.trim().is_empty() => Ok(Some((url, None))),
            _ => match self.scmsync_from_obsinfo(project, package)? {
                ObsinfoRead::Absent => Ok(None),
                ObsinfoRead::Found { url, body } => Ok(Some((url, Some(body)))),
                ObsinfoRead::Unusable => Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "{project}/{package} carries a _scmsync.obsinfo without a usable url and revision; refusing to treat it as not git-backed"
                    ),
                )),
            },
        }
    }

    /// The scmsync URL a package is synced from, for forward
    /// verification: the meta's `<scmsync>` when present, else
    /// the `_scmsync.obsinfo` `url` + `revision` — except a
    /// present-but-unusable obsinfo reads as no scmsync, not an
    /// error: the forward loop skips a hit it cannot verify,
    /// like one whose scmsync does not parse. Any other read
    /// error propagates. The obsinfo read takes the authenticated
    /// route, like [`ObsClient::package_scmsync`].
    pub(crate) fn package_scmsync_for_forward(
        &self,
        meta_scmsync: Option<String>,
        project: &str,
        package: &str,
    ) -> Result<Option<String>, GeectlError> {
        match meta_scmsync {
            Some(url) if !url.trim().is_empty() => Ok(Some(url)),
            _ => match self.scmsync_from_obsinfo(project, package)? {
                ObsinfoRead::Absent | ObsinfoRead::Unusable => Ok(None),
                ObsinfoRead::Found { url, .. } => Ok(Some(url)),
            },
        }
    }

    /// The obsinfo read behind the scmsync fallback: the
    /// authenticated read, through `cat`. A
    /// missing file is `Absent`; a present file without a usable
    /// `url`/`revision` is `Unusable`, never an error here — the
    /// caller decides whether that fails closed. Any other read
    /// error propagates.
    fn scmsync_from_obsinfo(
        &self,
        project: &str,
        package: &str,
    ) -> Result<ObsinfoRead, GeectlError> {
        match self.cat(project, package, "_scmsync.obsinfo", None) {
            Ok(body) => match parse_obsinfo_scmsync(&body) {
                Some(url) => Ok(ObsinfoRead::Found { url, body }),
                None => Ok(ObsinfoRead::Unusable),
            },
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(ObsinfoRead::Absent),
            Err(err) => Err(err),
        }
    }

    /// Search packages by substring (`GET
    /// /search/package?match=...`): the match is
    /// `contains(@name,'term') or contains(title,'term') or
    /// contains(description,'term')` — a substring match, not the
    /// exact match osc defaults to. Requires credentials; without
    /// them the search fails loudly before any request. An unexpected
    /// response (no `matches` count) is an error, never an empty
    /// list.
    pub fn search_packages(&self, term: &str) -> Result<Vec<PackageMatch>, GeectlError> {
        let term = validate_search_term(term)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("searching packages requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let match_expr = format!(
            "contains(@name,'{term}') or contains(title,'{term}') or contains(description,'{term}')"
        );
        let url = build_url(
            &self.base,
            &["search", "package"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_package_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS package search response for {:?}",
                    crate::url::sanitize_url_for_error(term)
                ),
            )
        })
    }

    /// Search published binaries by exact name in one project and
    /// repository (`GET /search/published/binary/id?match=...`): the
    /// published-binaries index, so a binary that is only built —
    /// present in the build pool but not yet published — is not
    /// returned. The match pins the name, project, and repository;
    /// the architecture is not pinned: a binary published for any
    /// architecture the repository carries counts. Requires
    /// credentials; an unexpected response is an error, never an
    /// empty list. An incomplete response — a malformed row skipped,
    /// or the server truncating the result set — that confirms no
    /// installable binary is an error, never absence: the lookup
    /// did not establish that no binary exists. An incomplete
    /// response that does confirm one still returns the rows.
    pub fn search_published_binaries(
        &self,
        project: &str,
        repository: &str,
        binary: &str,
    ) -> Result<Vec<PublishedBinary>, GeectlError> {
        let project = validate_equality_search_term(project)?;
        let repository = validate_equality_search_term(repository)?;
        let binary = validate_equality_search_term(binary)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "searching published binaries requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let match_expr = format!(
            "@name={} and @project={} and @repository={}",
            xpath_string_literal(binary),
            xpath_string_literal(project),
            xpath_string_literal(repository),
        );
        let url = build_url(
            &self.base,
            &["search", "published", "binary", "id"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let parsed = parse_published_binary_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS published-binary search response for {binary:?} in {project}/{repository}"
                ),
            )
        })?;
        // An incomplete response that confirms no installable binary
        // is a lookup failure, never absence: a skipped or truncated
        // row may have held the binary that would resolve the
        // lookup. An incomplete response that does confirm one still
        // settles the lookup — the missing rows cannot unresolve it.
        if parsed.incomplete && !parsed.binaries.iter().any(|binary| binary.is_installable()) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "incomplete OBS published-binary search response for {binary:?} in {project}/{repository}: the response was truncated or carried rows that could not be parsed, and no installable binary was confirmed, so the lookup did not establish absence"
                ),
            ));
        }
        Ok(parsed.binaries)
    }

    /// Search projects by substring (`GET
    /// /search/project?match=...`): the same substring match as
    /// [`ObsClient::search_packages`], over project names, titles,
    /// and descriptions. Requires credentials; an unexpected response
    /// is an error, never an empty list.
    pub fn search_projects(&self, term: &str) -> Result<Vec<ProjectMatch>, GeectlError> {
        let term = validate_search_term(term)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("searching projects requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let match_expr = format!(
            "contains(@name,'{term}') or contains(title,'{term}') or contains(description,'{term}')"
        );
        let url = build_url(
            &self.base,
            &["search", "project"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_project_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS project search response for {:?}",
                    crate::url::sanitize_url_for_error(term)
                ),
            )
        })
    }

    /// Search projects a person is involved in (`GET
    /// /search/project?match=person/@userid='...'`): every project
    /// whose meta names `userid` in a role. Requires credentials;
    /// an unexpected response is an error, never an empty list. The
    /// user id goes into the match through `xpath_string_literal`,
    /// which owns quoting, so a server-valid login carrying a quote
    /// is checked, not refused.
    ///
    /// An agent searches by person to find the projects a maintainer
    /// owns or watches, for example when routing a submission to the
    /// right devel project.
    pub fn search_projects_by_person(
        &self,
        userid: &str,
    ) -> Result<Vec<ProjectMatch>, GeectlError> {
        let userid = validate_equality_search_term(userid)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "searching projects by person requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let match_expr = format!("person/@userid={}", xpath_string_literal(userid));
        let url = build_url(
            &self.base,
            &["search", "project"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_project_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS project search response for person {userid:?}"),
            )
        })
    }

    /// Search packages a person is involved in (`GET
    /// /search/package?match=person/@userid='...'`): every package
    /// whose meta names `userid` in a role. Requires credentials;
    /// an unexpected response is an error, never an empty list. The
    /// user id goes into the match through `xpath_string_literal`,
    /// which owns quoting, so a server-valid login carrying a quote
    /// is checked, not refused.
    ///
    /// An agent searches by person to find the packages a maintainer
    /// owns or watches, for example when routing a submission to the
    /// right devel project.
    pub fn search_packages_by_person(
        &self,
        userid: &str,
    ) -> Result<Vec<PackageMatch>, GeectlError> {
        let userid = validate_equality_search_term(userid)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "searching packages by person requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let match_expr = format!("person/@userid={}", xpath_string_literal(userid));
        let url = build_url(
            &self.base,
            &["search", "package"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_package_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS package search response for person {userid:?}"),
            )
        })
    }

    /// Search projects naming a person directly or through one of
    /// the given groups (`GET /search/project?match=person/@userid='...'
    /// or `group/@groupid='...'`): the union of the direct-person
    /// matches and the matches of each group — a login who holds a
    /// role only through a group matches through the group term.
    /// Requires credentials; an unexpected response is an error,
    /// never an empty list. The user id and every group go
    /// into the match through `xpath_string_literal`, which owns
    /// quoting, so a server-valid login carrying a quote is
    /// checked, not refused.
    ///
    /// The search paginates (`limit=1000` pages): a group like
    /// `factory-maintainers` matches over a thousand projects, and
    /// the server refuses an unpaged search past its configured
    /// result limit — the pages read the whole union instead of
    /// failing it.
    pub fn search_projects_by_person_or_groups(
        &self,
        userid: &str,
        groups: &[String],
    ) -> Result<Vec<ProjectMatch>, GeectlError> {
        let match_expr = person_or_groups_match(userid, groups)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "searching projects by person requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        self.search_projects_paged(&match_expr, userid)
    }

    /// Search packages naming a person directly or through one of
    /// the given groups (`GET /search/package?match=person/@userid='...'
    /// or `group/@groupid='...'`): the union of the direct-person
    /// matches and the matches of each group. Requires credentials;
    /// an unexpected response is an error, never an empty list. The
    /// user id and every group go into the match through
    /// `xpath_string_literal`, which owns quoting, so a server-valid
    /// login carrying a quote is checked, not refused.
    ///
    /// The search paginates (`limit=1000` pages) like the project
    /// form: a group matching over a thousand packages reads in
    /// pages instead of failing on the server's result limit.
    pub fn search_packages_by_person_or_groups(
        &self,
        userid: &str,
        groups: &[String],
    ) -> Result<Vec<PackageMatch>, GeectlError> {
        let match_expr = person_or_groups_match(userid, groups)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "searching packages by person requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        self.search_packages_paged(&match_expr, userid)
    }

    /// Read every page of a project search (`limit=1000` pages): a
    /// page that comes back full may hide a next page, so the read
    /// continues until a short page — a total that lands exactly
    /// on a page boundary costs one empty trailing read.
    fn search_projects_paged(
        &self,
        match_expr: &str,
        userid: &str,
    ) -> Result<Vec<ProjectMatch>, GeectlError> {
        let mut all = Vec::new();
        let mut offset = 0usize;
        loop {
            let offset_arg = offset.to_string();
            let url = build_url(
                &self.base,
                &["search", "project"],
                &[
                    ("match", match_expr),
                    ("limit", "1000"),
                    ("offset", &offset_arg),
                ],
            );
            let body = self.http.get_with(&url, &self.credentials)?;
            let page = match parse_project_search(&body) {
                Some(page) => page,
                // A well-formed page at or past the total is empty,
                // not malformed: the loop only reaches this offset
                // after a full page, so the total says the trailing
                // read holds zero rows. Below the total, zero rows
                // stay suspicious and error, as before.
                None if is_past_end_search_page(&body, offset) => Vec::new(),
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!("unexpected OBS project search response for person {userid:?}"),
                    ));
                }
            };
            let full = page.len() == 1000;
            offset += page.len();
            all.extend(page);
            if !full {
                break;
            }
        }
        Ok(all)
    }

    /// Read every page of a package search (`limit=1000` pages),
    /// like the project form: a full page may hide a next page.
    fn search_packages_paged(
        &self,
        match_expr: &str,
        userid: &str,
    ) -> Result<Vec<PackageMatch>, GeectlError> {
        let mut all = Vec::new();
        let mut offset = 0usize;
        loop {
            let offset_arg = offset.to_string();
            let url = build_url(
                &self.base,
                &["search", "package"],
                &[
                    ("match", match_expr),
                    ("limit", "1000"),
                    ("offset", &offset_arg),
                ],
            );
            let body = self.http.get_with(&url, &self.credentials)?;
            let page = match parse_package_search(&body) {
                Some(page) => page,
                // Same past-end rule as the project form: a
                // well-formed page at or past the total is empty,
                // not malformed.
                None if is_past_end_search_page(&body, offset) => Vec::new(),
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!("unexpected OBS package search response for person {userid:?}"),
                    ));
                }
            };
            let full = page.len() == 1000;
            offset += page.len();
            all.extend(page);
            if !full {
                break;
            }
        }
        Ok(all)
    }

    /// Search packages developed in project `project` (`GET
    /// /search/package?match=devel/@project='...'`): every package
    /// whose meta names `project` as its devel project. With `term`,
    /// the substring match of [`ObsClient::search_packages`] is combined
    /// with the devel predicate (XPath `and`); without one, every package the
    /// devel project develops. The Factory devel-packages file is
    /// unioned in: a git-backed devel package carries no `<devel>`
    /// in its meta, so the search alone never lists it. Requires
    /// credentials; an unexpected response is an error, never an
    /// empty list. The project is a project name, validated as one;
    /// the term, when given, is validated like a search term — both
    /// go into single-quoted XPath string literals, where a quote
    /// would break out of the literal (XPath has no string escape).
    ///
    /// An agent searches by devel project to list what a devel
    /// project develops, for example when checking what lands in
    /// Factory from it.
    pub fn search_packages_by_devel_project(
        &self,
        project: &str,
        term: Option<&str>,
    ) -> Result<Vec<PackageMatch>, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        let term = match term {
            Some(term) => Some(validate_search_term(term)?),
            None => None,
        };
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "searching packages by devel project requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let match_expr = match term {
            Some(term) => format!(
                "(contains(@name,'{term}') or contains(title,'{term}') or contains(description,'{term}')) and devel/@project='{project}'"
            ),
            None => format!("devel/@project='{project}'"),
        };
        let url = build_url(
            &self.base,
            &["search", "package"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut matches = parse_package_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS package search response for devel project {project:?}"),
            )
        })?;
        // The git index maps Factory packages the OBS search cannot
        // see: a git-backed devel package carries no `<devel>` in
        // its meta, so the search never matches it. Union the index
        // entries for this devel project, as Factory packages with
        // no title or description — the file carries neither. A
        // term filters by package name, the same substring the OBS
        // match applies to the name; a file entry the search
        // already returned is not listed twice. A file fetch
        // failure is an error, never a silently partial list.
        let union_start = matches.len();
        for (name, devel) in self.devel_packages_index()?.iter() {
            let Some(mapped) = devel else {
                continue;
            };
            if mapped != project {
                continue;
            }
            if let Some(term) = &term
                && !name.contains(*term)
            {
                continue;
            }
            if matches
                .iter()
                .any(|m| m.project == FACTORY_PROJECT && m.name == *name)
            {
                continue;
            }
            matches.push(PackageMatch {
                name: name.clone(),
                project: FACTORY_PROJECT.to_string(),
                title: None,
                description: None,
            });
        }
        // The index is a map, so the unioned entries arrived in
        // iteration order: sort the tail back into name order, so
        // the listing reads the same every time.
        matches[union_start..].sort_by(|a, b| a.name.cmp(&b.name));
        Ok(matches)
    }

    /// Search packages developed in package `package` of project
    /// `project` (`GET
    /// /search/package?match=devel/@project='...' and
    /// devel/@package='...'`): every package whose meta names
    /// `project`/`package` as its devel package — the packages that
    /// break when the devel package is deleted. Requires
    /// credentials; an unexpected response is an error, never an
    /// empty list. Both names are project/package names, validated
    /// as such; both go into single-quoted XPath string literals,
    /// where a quote would break out of the literal (XPath has no
    /// string escape).
    ///
    /// The delete guards read this to refuse deleting a package
    /// that is the devel package of another package: the
    /// devel-delete guard (#869) and the stricter delete guard,
    /// which refuses deleting a repo that is the scmsync source
    /// for a Factory devel source. The git index is unioned in
    /// like the devel-project search: a Factory package whose
    /// devel lives only in the file is a dependent too, or the
    /// guards would pass and a devel source could be deleted.
    pub fn search_packages_by_devel_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<PackageMatch>, GeectlError> {
        validate_project_package(project, package)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "searching packages by devel package requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let match_expr = format!("devel/@project='{project}' and devel/@package='{package}'");
        let url = build_url(
            &self.base,
            &["search", "package"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut matches = parse_package_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS package search response for devel package {project}/{package}"
                ),
            )
        })?;
        // The git index maps Factory packages the OBS search cannot
        // see: a git-backed devel package carries no `<devel>` in
        // its meta, so the search never matches it. Union the index
        // entries for this devel package — the file keys the devel
        // package by the Factory package's own name — as Factory
        // packages with no title or description. A file entry the
        // search already returned is not listed twice. A file fetch
        // failure is an error, never a silently partial list.
        let union_start = matches.len();
        for (name, devel) in self.devel_packages_index()?.iter() {
            let Some(mapped) = devel else {
                continue;
            };
            if mapped != project || name != package {
                continue;
            }
            if matches
                .iter()
                .any(|m| m.project == FACTORY_PROJECT && m.name == *name)
            {
                continue;
            }
            matches.push(PackageMatch {
                name: name.clone(),
                project: FACTORY_PROJECT.to_string(),
                title: None,
                description: None,
            });
        }
        // The index is a map, so the unioned entries arrived in
        // iteration order: sort the tail back into name order, so
        // the listing reads the same every time.
        matches[union_start..].sort_by(|a, b| a.name.cmp(&b.name));
        Ok(matches)
    }

    /// List the packages devel project `project` develops, as
    /// Factory's devel mapping records them, sorted. Only the
    /// Factory matches are kept: the search attributes packages
    /// across projects, and a submission for an aggregate, a link,
    /// or a sibling project's package goes to the wrong project.
    /// Requires credentials; an unexpected response is an error,
    /// never an empty list.
    pub fn devel_packages(&self, project: &str) -> Result<Vec<String>, GeectlError> {
        let mut names: Vec<String> = self
            .search_packages_by_devel_project(project, None)?
            .into_iter()
            .filter(|match_| match_.project.as_str() == FACTORY_PROJECT)
            .map(|match_| match_.name)
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    }

    /// Search packages by their scmsync URL (`GET
    /// /search/package?match=starts-with(scmsync,'...')`): the
    /// packages whose git source starts with `repo_url` — the
    /// repo URL without a branch fragment, so `.git` and
    /// `#branch` spellings still match. A prefix search, not an
    /// exact one: a repo name that prefixes another (`foo` vs
    /// `foobar`) matches both, so the caller verifies each hit
    /// against the package's own scmsync URL before trusting it.
    /// Requires credentials; without them the search fails loudly
    /// before any request. An unexpected response (no `matches`
    /// count) is an error, never an empty list.
    pub fn search_packages_by_scmsync(
        &self,
        repo_url: &str,
    ) -> Result<Vec<PackageMatch>, GeectlError> {
        // The prefix is normalised the way `parse_scmsync_url`
        // normalises a stored scmsync URL — a `git+` scheme prefix,
        // userinfo, default ports, a trailing `.git` — so a stored
        // spelling the parser accepts is found by the search too,
        // instead of resolving to Skipped after the merge.
        let repo_url = crate::url::normalize_repo_url(repo_url)?;
        let repo_url = validate_search_term(&repo_url)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "searching packages by scmsync URL requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let match_expr = format!("starts-with(scmsync,'{repo_url}')");
        let url = build_url(
            &self.base,
            &["search", "package"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_package_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS package search response for scmsync URL {repo_url:?}"),
            )
        })
    }

    /// Search packages by exact name (`GET
    /// /search/package?match=@name='...'`): the packages whose
    /// name is exactly `name`. The forward-resolution discovery
    /// arm for Factory packages: their meta carries no
    /// `<scmsync>`, so the scmsync-prefix search cannot see
    /// them, and the package name is the repo name by
    /// convention — the caller verifies each hit against its
    /// own `_scmsync.obsinfo` before trusting it. Requires
    /// credentials; without them the search fails loudly
    /// before any request. An unexpected response (no
    /// `matches` count) is an error, never an empty list.
    pub fn search_packages_by_name(&self, name: &str) -> Result<Vec<PackageMatch>, GeectlError> {
        let name = validate_search_term(name)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                "searching packages by name requires OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])",
            ));
        }
        let match_expr = format!("@name='{name}'");
        let url = build_url(
            &self.base,
            &["search", "package"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_package_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS package search response for name {:?}",
                    crate::url::sanitize_url_for_error(name)
                ),
            )
        })
    }

    /// Count the projects whose scmsync URL starts with `url_prefix`
    /// (`GET /search/project/id?match=starts-with(scmsync,'...')`).
    /// Requires credentials; a response without a `matches` count is
    /// an error, never zero. The prefix is validated like a search
    /// term — it goes into a single-quoted XPath string literal,
    /// where a quote would break out of the literal (XPath has no
    /// string escape).
    ///
    /// An agent counts scmsync projects to see how much of a source
    /// tree is already git-managed, for example before deciding
    /// whether a bulk migration is worth proposing.
    /// Run the scmsync-prefix project search
    /// (`GET /search/project/id?match=starts-with(scmsync,'...')`)
    /// and return the raw response body. Shared by the count and the
    /// list, so the two cannot diverge on validation, credentials,
    /// or the XPath: `limit`/`offset` page the rows, and `verb`
    /// (`counting`/`listing`) names the operation in the
    /// credentials error.
    fn scmsync_search(
        &self,
        url_prefix: &str,
        limit: Option<u32>,
        offset: Option<u32>,
        verb: &str,
    ) -> Result<String, GeectlError> {
        let url_prefix = validate_search_term(url_prefix)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("{verb} scmsync projects requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let match_expr = format!("starts-with(scmsync,'{url_prefix}')");
        let limit = limit.map(|n| n.to_string());
        let offset = offset.map(|n| n.to_string());
        let mut query: Vec<(&str, &str)> = vec![("match", &match_expr)];
        if let Some(limit) = &limit {
            query.push(("limit", limit));
        }
        if let Some(offset) = &offset {
            query.push(("offset", offset));
        }
        let url = build_url(&self.base, &["search", "project", "id"], &query);
        self.http.get_with(&url, &self.credentials)
    }

    pub fn count_scmsync_projects(&self, url_prefix: &str) -> Result<u32, GeectlError> {
        // The count reads only the `matches` attribute, so one row
        // is enough: a broad prefix must not fetch every project
        // element just to count them.
        let body = self.scmsync_search(url_prefix, Some(1), None, "counting")?;
        parse_search_matches(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS scmsync search response for {:?}",
                    crate::url::sanitize_url_for_error(url_prefix)
                ),
            )
        })
    }

    /// The shared `/search/owner` request behind `owners`,
    /// `project_owners`, `owners_for_binary`, and
    /// `owners_for_package`: build the URL
    /// from `params`, GET it with credentials, and parse the
    /// `<collection>` of `<owner>` elements. An unexpected response
    /// (not a collection) is an error, never an empty list. The
    /// caller validates the names and labels the error with `label`.
    fn owner_search(
        &self,
        params: &[(&str, &str)],
        label: &str,
    ) -> Result<Vec<Owner>, GeectlError> {
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("searching owners requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(&self.base, &["search", "owner"], params);
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut owners = parse_owners(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS owner search response for {label}"),
            )
        })?;
        // Persons carry their email and realname: the search
        // itself returns name and role only, so each distinct login
        // costs one `whois` (`GET /person/<login>`), deduplicated
        // across owner entries: a person named twice is looked up
        // once. Groups are not persons and carry neither. A lookup
        // that 404s reads as no email and no realname — the person
        // is gone since the search returned them — while any other
        // failure still fails the search.
        let mut enriched: std::collections::HashMap<String, (Option<String>, Option<String>)> =
            std::collections::HashMap::new();
        for owner in &mut owners {
            for person in &mut owner.persons {
                let (email, realname) = match enriched.get(&person.name) {
                    Some((email, realname)) => (email.clone(), realname.clone()),
                    None => {
                        let enriched_person = match self.whois(&person.name) {
                            Ok(found) => (found.email, found.realname),
                            Err(err) if err.kind() == ErrorKind::NotFound => (None, None),
                            Err(err) => return Err(err),
                        };
                        enriched.insert(person.name.clone(), enriched_person.clone());
                        enriched_person
                    }
                };
                person.email = email;
                person.realname = realname;
            }
        }
        Ok(owners)
    }

    /// List the projects whose scmsync URL starts with `url_prefix`
    /// (`GET /search/project/id?match=starts-with(scmsync,'...')`):
    /// the same search the count reads, returning the projects
    /// themselves instead of their number. The id search carries no
    /// title or description, so the list carries names only, plus
    /// the server's total match count. Requires credentials; a
    /// malformed response is an error, never an empty list. The
    /// prefix is validated like a search term — it goes into a
    /// single-quoted XPath string literal, where a quote would break
    /// out of the literal (XPath has no string escape).
    ///
    /// The page is bounded: at most `limit` rows (default 100),
    /// starting at `offset` (default 0). A limit of 0 is an error.
    /// `matches` is the server's total, so a page ending before it
    /// means more matches exist past the page. A page starting at or
    /// past the total is empty, not an error: zero rows are expected
    /// once the offset has passed the last match.
    ///
    /// An agent lists scmsync projects to see which projects a git
    /// URL prefix already covers, for example when routing a
    /// submission to the git-backed project instead of a plain one.
    pub fn list_scmsync_projects(
        &self,
        url_prefix: &str,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> Result<ScmsyncProjectList, GeectlError> {
        const DEFAULT_LIMIT: u32 = 100;
        if limit == Some(0) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "invalid limit: 0".to_string(),
            ));
        }
        let limit = limit.unwrap_or(DEFAULT_LIMIT);
        let offset = offset.unwrap_or(0);
        let body = self.scmsync_search(url_prefix, Some(limit), Some(offset), "listing")?;
        let total = parse_search_matches(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS scmsync search response for {:?}",
                    crate::url::sanitize_url_for_error(url_prefix)
                ),
            )
        })?;
        let matches = match parse_project_search(&body) {
            Some(matches) => matches,
            // A well-formed page past the last match is empty, not
            // malformed: the total says how many matches exist, and
            // the requested offset is at or past it, so zero rows
            // are expected there. Below the total, zero rows stay
            // suspicious and error, as before. The collection check
            // keeps a non-collection body an error even when it
            // carries a matches count: the total alone does not make
            // a response well-formed.
            None if is_search_collection(&body) && offset >= total => Vec::new(),
            None => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS scmsync search response for {:?}",
                        crate::url::sanitize_url_for_error(url_prefix)
                    ),
                ));
            }
        };
        Ok(ScmsyncProjectList {
            projects: matches.into_iter().map(|match_| match_.name).collect(),
            matches: total,
            offset,
        })
    }

    /// The maintenance project maintaining `target_project`, when
    /// one exists (`GET /search/project/id?match=maintenance/maintains/@project='...'`):
    /// the project whose `<maintenance><maintains>` lists the
    /// target. The first match wins. None when no maintenance
    /// project maintains the target. Requires credentials; an
    /// unexpected response is an error, never an empty answer.
    ///
    /// A forward files a maintenance incident instead of a submit
    /// request when the hop target is maintained; this is the
    /// lookup behind that decision, mirroring the search osc runs
    /// after the server refuses the submit with
    /// `submit_request_rejected` — here it runs before filing,
    /// because the transport drops the server's error code.
    pub(crate) fn maintenance_project_for(
        &self,
        target_project: &str,
    ) -> Result<Option<String>, GeectlError> {
        let target_project = validate_search_term(target_project)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "finding the maintenance project requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let match_expr = format!("maintenance/maintains/@project='{target_project}'");
        let url = build_url(
            &self.base,
            &["search", "project", "id"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let projects = parse_project_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS maintenance search response for {target_project:?}"),
            )
        })?;
        Ok(projects.into_iter().map(|project| project.name).next())
    }

    /// The instance's maintenance project: the project carrying the
    /// maintenance-project attribute (`attribute`, default
    /// `OBS:MaintenanceProject`), the incident target `osc mr`
    /// files into when it names none. First match wins; none is
    /// an error, never an empty answer. Requires credentials.
    pub(crate) fn maintenance_project(
        &self,
        attribute: Option<&str>,
    ) -> Result<String, GeectlError> {
        let attribute = attribute.unwrap_or("OBS:MaintenanceProject");
        if !valid_attribute_name(attribute) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS attribute name: {attribute:?} (expected NAMESPACE:NAME)"),
            ));
        }
        // The attribute is interpolated into a single-quoted XPath
        // literal below (XPath has no string escape), so a quote or
        // a backslash in it would break out of the literal.
        validate_search_term(attribute)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "finding the maintenance project requires OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let match_expr = format!("attribute/@name='{attribute}'");
        let url = build_url(
            &self.base,
            &["search", "project", "id"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let projects = parse_project_search(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS maintenance-project search response",
            )
        })?;
        projects
            .into_iter()
            .map(|project| project.name)
            .next()
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ConfigError,
                    format!("no project on this instance carries the {attribute} attribute; check -A/the configured instance"),
                )
            })
    }

    /// The owners of package `package` in project `project` (`GET
    /// /search/owner?project=...&package=...`). Requires credentials;
    /// without them the search fails loudly before any request. An
    /// unexpected response (not a collection) is an error, never an
    /// empty list. Each person carries the email and realname from
    /// `whois()`: the search returns name and role only, so the
    /// lookup costs one `GET /person/<login>` per distinct login in
    /// the result (see `owner_search`).
    ///
    /// Whether `/search/owner` itself returns emails for git-backed
    /// packages settles only against the live API, not the tree.
    pub fn owners(&self, project: &str, package: &str) -> Result<Vec<Owner>, GeectlError> {
        validate_project_package(project, package)?;
        self.owner_search(
            &[("project", project), ("package", package)],
            &format!("package {project}/{package}"),
        )
    }

    /// The owners of project `project` (`GET
    /// /search/owner?project=...`): the project and its ancestor
    /// projects, with no package named, so no package entry is in
    /// the list. Requires credentials; an unexpected response or
    /// an unknown project is an error, never an empty list.
    /// Persons carry their email and realname, as in
    /// [`ObsClient::owners`].
    pub fn project_owners(&self, project: &str) -> Result<Vec<Owner>, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        self.owner_search(&[("project", project)], &format!("project {project:?}"))
    }

    /// The owners of binary `binary` (`GET
    /// /search/owner?binary=...`). Requires credentials; an
    /// unexpected response is an error, never an empty list. Persons
    /// carry their email and realname, as in [`ObsClient::owners`].
    pub fn owners_for_binary(&self, binary: &str) -> Result<Vec<Owner>, GeectlError> {
        validate_obs_names(&[("binary", binary)])?;
        self.owner_search(&[("binary", binary)], &format!("binary {binary:?}"))
    }

    /// The owners of package `package`, in the owner root projects
    /// (`GET /search/owner?package=...`). Requires credentials; an
    /// unexpected response is an error, never an empty list. A 400 or
    /// 404 from the server means no owner root project holds the
    /// package, so that is an empty list, not invalid input: the
    /// server's `owner` action renders 400 `no_binary` exactly when
    /// the package-only scan finds no owner root project holding
    /// the package, and 404 exactly when the `OBS:OwnerRootProject`
    /// attribute type itself is absent (`AttribType.find_by_name!`);
    /// no other 400 comes out of that action for a package-only
    /// search. No `limit` or `devel` parameter is sent: the server's
    /// defaults
    /// apply — a package search returns every hit (the limit default
    /// of 1 covers binary searches only), so the result is every
    /// owner the server reports. Persons carry their email and realname, as in
    /// [`ObsClient::owners`].
    pub fn owners_for_package(&self, package: &str) -> Result<Vec<Owner>, GeectlError> {
        validate_obs_names(&[("package", package)])?;
        match self.owner_search(&[("package", package)], &format!("package {package:?}")) {
            Ok(owners) => Ok(owners),
            // A 400/404 here is the server saying the package lives
            // in no owner root project — 400 `no_binary` when no root
            // project holds it, 404 when the attribute type itself is
            // absent — so it has no owners: an empty list, not a
            // failed lookup. Any other failure stays an error.
            Err(e) if e.kind() == ErrorKind::InvalidInput || e.kind() == ErrorKind::NotFound => {
                Ok(Vec::new())
            }
            Err(e) => Err(e),
        }
    }

    /// The maintainers of package `package` in project `project`:
    /// the owners filtered to role `maintainer`, as `(name, role)`
    /// pairs (persons and groups flattened); persons carry their
    /// email and realname, as in [`ObsClient::owners`].
    pub fn maintainers(&self, project: &str, package: &str) -> Result<Vec<NamedRole>, GeectlError> {
        Ok(Self::maintainers_from_owners(
            self.owners(project, package)?,
        ))
    }

    /// The maintainers of project `project`: the project owners
    /// filtered to role `maintainer`, as `(name, role)` pairs
    /// (persons and groups flattened); persons carry their email
    /// and realname, as in [`ObsClient::owners`]. No package entry
    /// is in the list, so a name here maintains the project or an
    /// ancestor project; a name only in [`ObsClient::maintainers`]
    /// maintains the package itself. One row per owner entry, so
    /// a name maintaining both the project and an ancestor
    /// project appears twice.
    pub fn project_maintainers(&self, project: &str) -> Result<Vec<NamedRole>, GeectlError> {
        Ok(Self::maintainers_from_owners(self.project_owners(project)?))
    }

    /// The owners filtered to role `maintainer`, as `(name, role)`
    /// pairs (persons and groups flattened).
    fn maintainers_from_owners(owners: Vec<Owner>) -> Vec<NamedRole> {
        let mut maintainers = Vec::new();
        for owner in owners {
            maintainers.extend(
                owner
                    .persons
                    .into_iter()
                    .filter(|person| person.role == "maintainer"),
            );
            maintainers.extend(
                owner
                    .groups
                    .into_iter()
                    .filter(|group| group.role == "maintainer"),
            );
        }
        maintainers
    }

    /// Read the person `login` (`GET /person/<login>`). Requires
    /// credentials; without them the read fails loudly before any
    /// request. An unknown login is an error, never an empty person.
    pub fn whois(&self, login: &str) -> Result<Person, GeectlError> {
        validate_login(login)?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("reading a person requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(&self.base, &["person", login], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_person(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS person response for login {login:?}"),
            )
        })
    }

    /// Read the members of the group `group` (`GET
    /// /group/<group>`): the logins of its `<person userid/>`
    /// members, in server order. The membership read a consumer
    /// uses to prove the acting identity holds a group-asked
    /// review. Requires credentials; without them the read fails
    /// loudly before any request. An unknown group is an error,
    /// never an empty list.
    pub fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError> {
        validate_obs_names(&[("group", group)])?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("reading a group requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(&self.base, &["group", group], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_group_members(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS group response for group {group:?}"),
            )
        })
    }

    /// List every OBS group (`GET /group`): the directory of group
    /// names. Requires credentials; a malformed directory fails
    /// closed. The memberships list reads it to find the groups a
    /// login belongs to — the person search matches direct
    /// `<person>` entries only, so group-mediated memberships need
    /// the group names first.
    pub fn group_list(&self) -> Result<Vec<String>, GeectlError> {
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("listing OBS groups requires OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let url = build_url(&self.base, &["group"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        crate::obs::build::parse_directory_entry_names(&body)
    }

    /// The link target of package `package` in project `project`
    /// (`GET /source/<project>/<package>`, reading the
    /// listing's `<linkinfo project package/>`), or None when the
    /// package links nothing. Requires credentials: the read sends
    /// the client's credentials. A
    /// missing package is an error, never None — only a listing
    /// without linkinfo reads as "no link".
    pub fn link_target(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        validate_project_package(project, package)?;
        Ok(self
            .authed_directory_listing(project, package, &[])?
            .linkinfo)
    }

    /// The listing and the `_link` must name the same target — a disagreement
    /// means the server moved under the read.
    pub(crate) fn resolve_link_target(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<Option<LinkRef>, GeectlError> {
        self.resolve_link_target_with(project, package, rev, parse_link, |link| {
            (link.project.clone(), link.package.clone())
        })
    }

    /// The `_link` target's coordinates only, without pin validation: a
    /// `_link` with a valid project/package but an unparsable pin still
    /// resolves, for callers that only need the coordinates.
    pub(crate) fn resolve_link_target_coords(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        self.resolve_link_target_with(project, package, None, parse_link_coords, |coords| {
            coords.clone()
        })
    }

    /// The shared listing-plus-`_link` cross-check: `parse` reads the
    /// `_link`, `coords_of` names the target it points at.
    fn resolve_link_target_with<T>(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
        parse: impl Fn(&str, &str, &str) -> Result<T, GeectlError>,
        coords_of: impl Fn(&T) -> (String, String),
    ) -> Result<Option<T>, GeectlError> {
        let (listing, _) = self.directory_listing_rev(project, package, rev)?;
        let Some((target_project, target_package)) = listing.linkinfo else {
            return Ok(None);
        };
        let link_text = match self.cat(project, package, "_link", rev.cloned()) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the _link of {project}/{package} is listed but cannot be read: the server moved under the read; retry the operation"
                    ),
                ));
            }
            Err(err) => return Err(err),
        };
        let parsed = parse(&link_text, project, package)?;
        let (parsed_project, parsed_package) = coords_of(&parsed);
        if parsed_project != target_project || parsed_package != target_package {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the _link of {project}/{package} points at {parsed_project}/{parsed_package}, but its directory listing names {target_project}/{target_package}: the server moved under the read; retry the operation"
                ),
            ));
        }
        Ok(Some(parsed))
    }

    /// The `_link` file alone defines the link here: the listing's linkinfo is
    /// not consulted — callers that need the two to agree use [`ObsClient::resolve_link_target`].
    pub fn expand_link(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<ExpandedLink, GeectlError> {
        validate_project_package(project, package)?;
        assert_obs_revision(rev)?;
        let (listing, link) = self.raw_link_files(project, package, rev)?;
        let (target, baserev, branch) = match &link {
            Some(link_ref) => (
                Some((link_ref.project.clone(), link_ref.package.clone())),
                link_ref.baserev.as_ref().map(|r| r.to_string()),
                link_ref.branch,
            ),
            None => (None, None, false),
        };
        let mut levels = vec![ExpandedLinkLevel {
            project: project.to_string(),
            package: package.to_string(),
            rev: rev.cloned(),
            files: link_file_md5s(&listing),
        }];
        let files = self
            .expand_link_merged(listing, link, project, package, 0, &mut levels)?
            .into_iter()
            .map(|(name, file)| SourceFile {
                name,
                size: file.size,
                mtime: None,
                md5: file.md5,
            })
            .collect();
        Ok(ExpandedLink {
            files,
            target,
            baserev,
            branch,
            levels,
        })
    }

    /// Shared with forward-check: its expansion calls this directly, so one merge serves both.
    /// `levels` collects the chain's levels, outermost first — the
    /// caller records the own level before this call, and the target
    /// reads below record theirs. The base read of a branch link
    /// records into a scratch vec instead: the base is the branch's
    /// base, not a step of the chain.
    pub(crate) fn expand_link_merged(
        &self,
        listing: BTreeMap<String, LinkFile>,
        link: Option<LinkRef>,
        project: &str,
        package: &str,
        depth: usize,
        levels: &mut Vec<ExpandedLinkLevel>,
    ) -> Result<BTreeMap<String, LinkFile>, GeectlError> {
        let Some(link_ref) = link else {
            return Ok(listing
                .into_iter()
                .filter(|(name, _)| name.as_str() != "_link")
                .collect());
        };
        // One kind for depth-exceeded, like the forward-check
        // arm: the chain comes from the server's packages, not
        // from the caller's input.
        if depth >= MAX_LINK_DEPTH {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the link chain for {project}/{package} is deeper than {MAX_LINK_DEPTH} levels: the links likely form a cycle; check the _link files"
                ),
            )
            .with_remediation("check the _link files for a cycle"));
        }
        let (target_rev, target_at) = link_ref.target_rev();
        let target = self.expand_link_at(
            &link_ref.project,
            &link_ref.package,
            target_rev,
            depth + 1,
            "target listing",
            target_at,
            levels,
        )?;
        let own: BTreeMap<String, LinkFile> = listing
            .into_iter()
            .filter(|(name, _)| name.as_str() != "_link")
            .collect();
        if link_ref.branch {
            if let Some(baserev) = &link_ref.baserev {
                let base = self.expand_link_at(
                    &link_ref.project,
                    &link_ref.package,
                    Some(baserev),
                    depth + 1,
                    "base listing",
                    "baserev",
                    &mut Vec::new(),
                )?;
                Ok(Self::merge_branch_files(&own, &base, &target))
            } else {
                // A branch link without a baserev has no base to
                // merge against: the package's own files overlay
                // the target's.
                let mut merged = target;
                merged.extend(own);
                Ok(merged)
            }
        } else {
            // A plain link overlays its own files on the target (pinned at its target_rev above).
            let mut merged = target;
            merged.extend(own);
            Ok(merged)
        }
    }

    /// A nested read failure keeps its kind: a dangling link still reads as
    /// NotFound, so the changelog probe keeps working.
    #[allow(clippy::too_many_arguments)]
    fn expand_link_at(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
        depth: usize,
        what: &str,
        at: &str,
        levels: &mut Vec<ExpandedLinkLevel>,
    ) -> Result<BTreeMap<String, LinkFile>, GeectlError> {
        let files = self.listed_files(project, package, rev).map_err(|err| {
            let pinned = rev.map(|rev| format!(" at {at} {rev}")).unwrap_or_default();
            let context = format!("cannot read the {what} of {project}/{package}{pinned}: {err}");
            err.with_context(context)
        })?;
        levels.push(ExpandedLinkLevel {
            project: project.to_string(),
            package: package.to_string(),
            rev: rev.cloned(),
            files: link_file_md5s(&files),
        });
        let link = self.read_link_ref(project, package, rev, &files)?;
        self.expand_link_merged(files, link, project, package, depth, levels)
    }

    /// (files, link) of a package at a revision: the files as
    /// `{name: LinkFile}` (md5 and size), and the `_link` coordinates when the listing
    /// carries one. The `_link` is read at the same revision as
    /// the listing, so the expansion is the link definition at the
    /// revision asked for.
    fn raw_link_files(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<RawLinkFiles, GeectlError> {
        let files = self.listed_files(project, package, rev)?;
        let link = self.read_link_ref(project, package, rev, &files)?;
        Ok((files, link))
    }

    /// The `{name: LinkFile}` files of a package at a revision, from
    /// its directory listing.
    fn listed_files(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<BTreeMap<String, LinkFile>, GeectlError> {
        let listing = self.list_files(project, package, rev, false)?;
        let mut files = BTreeMap::new();
        for entry in listing.entries {
            files.insert(
                entry.name,
                LinkFile {
                    md5: entry.md5,
                    size: entry.size,
                },
            );
        }
        Ok(files)
    }

    /// The file is listed, so a missing read is hidden or a race, never "no link".
    fn read_link_ref(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
        files: &BTreeMap<String, LinkFile>,
    ) -> Result<Option<LinkRef>, GeectlError> {
        if files.contains_key("_link") {
            let text = self.cat(project, package, "_link", rev.cloned())?;
            Ok(Some(parse_link(&text, project, package)?))
        } else {
            Ok(None)
        }
    }

    /// Merge a branch link three ways against its `baserev`, as OBS does.
    /// A missing size stays unset: the winning directory entry
    /// supplies a present size whole, and the merge never fills a
    /// missing size from another entry.
    pub(crate) fn merge_branch_files(
        local: &BTreeMap<String, LinkFile>,
        base: &BTreeMap<String, LinkFile>,
        target: &BTreeMap<String, LinkFile>,
    ) -> BTreeMap<String, LinkFile> {
        let mut names: BTreeSet<&String> = BTreeSet::new();
        names.extend(local.keys());
        names.extend(base.keys());
        names.extend(target.keys());
        let mut merged: BTreeMap<String, LinkFile> = BTreeMap::new();
        for name in names {
            // The merge compares md5s only; the winning file's entry
            // is taken whole, so its size rides along with its md5.
            match (local.get(name), base.get(name)) {
                (Some(local_file), Some(base_file)) if local_file.md5 != base_file.md5 => {
                    merged.insert(name.clone(), local_file.clone());
                }
                (Some(local_file), None) => {
                    merged.insert(name.clone(), local_file.clone());
                }
                (Some(_), Some(_)) => {
                    if let Some(target_file) = target.get(name) {
                        merged.insert(name.clone(), target_file.clone());
                    }
                }
                (None, None) => {
                    if let Some(target_file) = target.get(name) {
                        merged.insert(name.clone(), target_file.clone());
                    }
                }
                // The branch removed the file: absent, whatever the
                // target holds.
                (None, Some(_)) => {}
            }
        }
        merged
    }

    /// Whether `name` is an internal scmsync file: the server's
    /// bookkeeping beside a git-backed package's sources, not package
    /// content. `_scmsync.obsinfo` records the synced commit;
    /// `build.specials.obscpio` is the synced tree. See
    /// https://github.com/openSUSE/osc/issues/2240. The match is by
    /// filename only, in every package: a native package carrying a
    /// file of the same name has it hidden from diffs too. Scoping
    /// the skip to git-backed packages would cost a meta read per
    /// diff, so the by-name skip stands.
    pub(crate) fn is_scmsync_internal_file(name: &str) -> bool {
        matches!(name, "_scmsync.obsinfo" | "build.specials.obscpio")
    }

    /// The per-file diff between two listings, one per package:
    /// files added, modified (contents differ), or deleted, each
    /// with a unified diff. Unchanged files do not appear. A file
    /// whose bytes are not valid UTF-8 is listed binary instead of
    /// failing the diff (see [`ObsClient::revision_patch`]): `binary:
    /// true` with the md5 and size the listing carries and no diff.
    /// The internal scmsync files (`_scmsync.obsinfo`,
    /// `build.specials.obscpio`) are skipped on both sides: they are
    /// server bookkeeping for a git-backed package, not package
    /// content, so their churn is not a diff. The skip is by filename
    /// in every package, not only in git-backed ones.
    fn diff_files(
        &self,
        old_project: &str,
        old_package: &str,
        old_files: &[SourceFile],
        new_project: &str,
        new_package: &str,
        new_files: &[SourceFile],
    ) -> Result<Vec<FilePatch>, GeectlError> {
        let mut patches = Vec::new();
        for new in new_files {
            if Self::is_scmsync_internal_file(&new.name) {
                continue;
            }
            match old_files.iter().find(|old| old.name == new.name) {
                None => {
                    // Added: the whole file is new.
                    let bytes = self.cat_bytes(new_project, new_package, &new.name, None)?;
                    if let Some(patch) = file_patch_from_bytes(&new.name, None, Some((new, &bytes)))
                    {
                        patches.push(patch);
                    }
                }
                Some(old) if old.md5 != new.md5 => {
                    let old_bytes = self.cat_bytes(old_project, old_package, &new.name, None)?;
                    let new_bytes = self.cat_bytes(new_project, new_package, &new.name, None)?;
                    if let Some(patch) = file_patch_from_bytes(
                        &new.name,
                        Some((old, &old_bytes)),
                        Some((new, &new_bytes)),
                    ) {
                        patches.push(patch);
                    }
                }
                Some(_) => {}
            }
        }
        for old in old_files {
            if Self::is_scmsync_internal_file(&old.name) {
                continue;
            }
            if !new_files.iter().any(|new| new.name == old.name) {
                let bytes = self.cat_bytes(old_project, old_package, &old.name, None)?;
                if let Some(patch) = file_patch_from_bytes(&old.name, Some((old, &bytes)), None) {
                    patches.push(patch);
                }
            }
        }
        patches.sort_by(|a, b| a.filename.cmp(&b.filename));
        Ok(patches)
    }

    /// The per-file diff between package `old_package` in project
    /// `old_project` and package `new_package` in project
    /// `new_project`: the files added, modified (contents differ),
    /// or deleted, each with a unified diff. Unchanged files do not
    /// appear. A file whose bytes are not valid UTF-8 is listed
    /// binary with its md5 and size instead of failing the call (see
    /// `diff_files`). The two sides may be differently-named packages;
    /// the same-name case is the per-package half of
    /// [`ObsClient::project_diff`].
    ///
    /// Two reads (`GET /source/<project>/<package>`,
    /// one per side) plus one file read per added or deleted
    /// file and two per changed file, all with the client's
    /// credentials. A failed read aborts the whole diff with its
    /// error, never a
    /// partial list — including a missing package on either side.
    /// The internal scmsync files are skipped (see `diff_files`).
    pub fn diff_packages(
        &self,
        old_project: &str,
        old_package: &str,
        new_project: &str,
        new_package: &str,
    ) -> Result<Vec<FilePatch>, GeectlError> {
        validate_obs_names(&[
            ("old project", old_project),
            ("old package", old_package),
            ("new project", new_project),
            ("new package", new_package),
        ])?;
        let old_files = self
            .list_files(old_project, old_package, None, false)?
            .entries;
        let new_files = self
            .list_files(new_project, new_package, None, false)?
            .entries;
        self.diff_files(
            old_project,
            old_package,
            &old_files,
            new_project,
            new_package,
            &new_files,
        )
    }

    /// Diff two projects package by package (`old` vs `new`): every
    /// package in either project is classified — identical (same
    /// files, same contents), differs (files added, removed, or
    /// changed), only-in-old, or only-in-new — with a per-file
    /// unified diff for the packages that differ. `include` narrows
    /// the diff to the named packages (empty means all); `exclude`
    /// drops the named packages. With `annotate_requests`, each
    /// differing package is annotated with the ids of the open
    /// submit requests involving it in the `new` project (which
    /// requires credentials, like
    /// [`ObsClient::open_requests_for_package`]).
    ///
    /// A package only in the new project is its own status
    /// (`OnlyInNew`), not folded into identical: the caller decides
    /// what a new package means. The file comparison is by md5, so a
    /// file that only changed metadata does not count as changed.
    ///
    /// Cost: the diff is one sequential fan-out — two package
    /// listings, then per package present in both projects two file
    /// listings plus one file read per added or deleted file and two
    /// per changed file, and with `annotate_requests` one open-request
    /// search per differing package. A large project is that many
    /// sequential round-trips, with no concurrency bound and no cap:
    /// the client is synchronous (`&dyn HttpClient` carries no `Sync`
    /// bound, and the test fake is `RefCell`-based), so the fan-out
    /// cannot be parallelized without a transport refactor. Each
    /// item still fails closed: the first failed read aborts the
    /// whole diff with its error, never a partial list.
    pub fn project_diff(
        &self,
        old: &str,
        new: &str,
        include: &[&str],
        exclude: &[&str],
        annotate_requests: bool,
    ) -> Result<Vec<PackageDiff>, GeectlError> {
        validate_obs_names(&[("old project", old), ("new project", new)])?;
        for name in include.iter().chain(exclude.iter()) {
            validate_obs_names(&[("package", name)])?;
        }
        let old_packages = self.list_packages(old)?;
        let new_packages = self.list_packages(new)?;
        let mut names: Vec<String> = old_packages
            .iter()
            .chain(new_packages.iter())
            .cloned()
            .collect();
        names.sort();
        names.dedup();
        let mut diffs = Vec::new();
        for name in names {
            if !include.is_empty() && !include.contains(&name.as_str()) {
                continue;
            }
            if exclude.contains(&name.as_str()) {
                continue;
            }
            let in_old = old_packages.contains(&name);
            let in_new = new_packages.contains(&name);
            let (status, files) = match (in_old, in_new) {
                (true, false) => (PackageDiffStatus::OnlyInOld, Vec::new()),
                (false, true) => (PackageDiffStatus::OnlyInNew, Vec::new()),
                (true, true) => {
                    let old_files = self.list_files(old, &name, None, false)?.entries;
                    let new_files = self.list_files(new, &name, None, false)?.entries;
                    let files = self.diff_files(old, &name, &old_files, new, &name, &new_files)?;
                    let status = if files.is_empty() {
                        PackageDiffStatus::Identical
                    } else {
                        PackageDiffStatus::Differs
                    };
                    (status, files)
                }
                (false, false) => unreachable!("package in neither project"),
            };
            let requests = if annotate_requests && status == PackageDiffStatus::Differs {
                self.open_requests_for_package(new, &name)?
            } else {
                Vec::new()
            };
            diffs.push(PackageDiff {
                name,
                status,
                files,
                requests,
            });
        }
        Ok(diffs)
    }

    /// Build the OBS search URL for open submit requests targeting
    /// `package`. The match expression is XPath over the request XML;
    /// the submit restriction is applied client-side in
    /// `parse_submit_request_ids`, so a request of another type that
    /// targets the package does not block filing.
    /// The package name goes into a single-quoted XPath string
    /// literal, so it must be a valid OBS package name
    /// (`[A-Za-z0-9_.+-:]`); anything else is rejected rather than
    /// quoted, because XPath has no string escape and a quote in the
    /// name would break out of the literal.
    pub fn search_url(&self, package: &str) -> Result<String, GeectlError> {
        validate_obs_names(&[("package", package)])?;
        // The match narrows to actions targeting the package in the
        // open states. It does NOT filter by action type: the submit
        // filter lives client-side in `parse_submit_request_ids`, on
        // the response the server actually returns. The search
        // engine does whitelist `action/@type`, so the match could
        // filter server-side — that is a follow-up, not this change;
        // the client-side filter stays as defence-in-depth.
        let match_expr = format!(
            "action/target/@package='{package}' and {}",
            RequestState::states_xpath(RequestState::OPEN_STATES)
        );
        Ok(build_url(
            &self.base,
            &["search", "request"],
            &[("match", &match_expr)],
        ))
    }

    /// Build the OBS search URL for open submit requests for one
    /// forward hop — from `source_project`/`source_package` to
    /// `target_project`/`target_package`: the hop-scoped twin of
    /// [`ObsClient::search_url`]. The match scopes source and
    /// target to a single action — `action[...]` with all four
    /// coordinates in one predicate, like `open_action_request_ids`
    /// — so a multi-action request cannot match by spreading the
    /// hop across actions: the package of one action and the
    /// project of another never counts. A forward filing therefore
    /// finds only an earlier forward for the same hop, never an
    /// open request for the same package aimed elsewhere. All four
    /// names go into single-quoted XPath string literals, so all
    /// must be valid OBS names.
    pub fn search_url_for_target(
        &self,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
    ) -> Result<String, GeectlError> {
        for (label, value) in [
            ("source project", source_project),
            ("target project", target_project),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS project name for {label}: {value:?}"),
                ));
            }
        }
        for (label, value) in [
            ("source package", source_package),
            ("target package", target_package),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for {label}: {value:?}"),
                ));
            }
        }
        let match_expr = format!(
            "action[source/@project='{source_project}' and source/@package='{source_package}' and target/@project='{target_project}' and target/@package='{target_package}'] and {}",
            RequestState::states_xpath(RequestState::OPEN_STATES)
        );
        Ok(build_url(
            &self.base,
            &["search", "request"],
            &[("match", &match_expr)],
        ))
    }

    /// Delete one file from a package on OBS
    /// (`DELETE /source/<project>/<package>/<filename>`), without
    /// validating the names: the caller validated them. This is an
    /// internal step — detaching a branch whose link target is gone
    /// drops the `_link` — not a public operation, so the caller owns
    /// the dry-run guard. Success is the `<status code="ok"/>` body:
    /// the API discards the backend's revision and reports only
    /// that the delete landed, so no revision is returned.
    pub(crate) fn delete_file_unchecked(
        &self,
        project: &str,
        package: &str,
        filename: &str,
    ) -> Result<(), GeectlError> {
        let url = build_url(
            &self.base,
            &["source", project, package, filename],
            &[("comment", format!("removed {filename}").as_str())],
        );
        let body = self.http.delete(&url, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS delete response for file {project}/{package}/{filename}"),
            ))
        }
    }

    /// Delete file `filename` from package `package` in project
    /// `project` on OBS (`DELETE
    /// /source/<project>/<package>/<filename>`). Requires credentials;
    /// without them the call fails loudly before any request. In
    /// dry-run the delete is recorded in the plan and nothing is
    /// deleted — the guard answers before the method's internal credentials check, like
    /// `delete_link` — and the result is `()`: the API discards the
    /// backend's revision and reports only that the delete landed.
    ///
    /// An agent deletes a file to drop a stale or superseded file
    /// from a branch package — a replaced tarball, an obsolete
    /// `.obscpio` — without deleting the package itself.
    /// Success is the `<status code="ok"/>` body; any other body is
    /// a server error, never success.
    ///
    /// The filename rule is the delete rule, not the upload rule:
    /// any name the server already holds deletes — one-character
    /// names, dotfiles — only an empty name, a `/`, and `.`/`..`
    /// are rejected. The server records the delete with the fixed
    /// comment `removed <file>`; there is no `--comment` option,
    /// unlike `delete-package` — the asymmetry is intentional.
    /// The delete is not idempotent: deleting a file that is
    /// already gone is refused by the server ([`ErrorKind::NotFound`]).
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses a delete from the package's devel project.
    pub fn delete_file(
        &self,
        project: &str,
        package: &str,
        filename: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        validate_project_package(project, package)?;
        if !valid_obs_filename_for_delete(filename) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS file name: {filename:?}"),
            ));
        }
        // The opt-in devel-project guard, like the dry-run guard
        // below: off by default, `--force` bypasses it. It runs
        // before the dry-run plan, so the plan refuses a delete
        // the live path would refuse.
        refuse_devel_project_target(self, project, package, "delete-file", bypass)?;
        // The dry-run guard: in dry-run the delete is recorded in the
        // plan and nothing is deleted — not even the credentials
        // check runs. Without this, a dry-run caller invoking delete
        // directly would mutate the server.
        if !dry_run.allow(&format!(
            "delete file {project}/{package}/{filename}{} (unverified: dry-run does not check the file exists)",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot delete a file without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        self.delete_file_unchecked(project, package, filename)
    }

    /// Delete the `_link` of package `package` in project `project`
    /// on OBS (`DELETE /source/<project>/<package>/_link`).
    /// Requires credentials; without them the call fails loudly
    /// before any request. In dry-run the delete is recorded in the
    /// plan and nothing is deleted — the guard answers before the method's internal credentials check, like `create_package`.
    ///
    /// An agent deletes a link to unlink a package from its source:
    /// the package keeps its files and meta, but stops tracking the
    /// source. A link that is not there is refused by the server.
    ///
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses deleting the link of a package in the
    /// package's devel project.
    ///
    /// Success is the `<status code="ok"/>` body; any other body is
    /// a server error, never success.
    pub fn delete_link(
        &self,
        project: &str,
        package: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        validate_project_package(project, package)?;
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a delete the live path would refuse.
        refuse_devel_project_target(self, project, package, "delete-link", bypass)?;
        if !dry_run.allow(&format!(
            "delete link of {project}/{package}{} (unverified: dry-run does not check the link exists)",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "cannot delete the link of a package without OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        self.delete_file_unchecked(project, package, "_link")
    }

    /// Validate a project-delete request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live delete should run.
    pub(crate) fn delete_project_plan(
        project: &str,
        options: &DeleteProjectOptions,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        // Validate the comment before the dry-run guard, so a
        // dry-run plan never promises a delete the server would
        // refuse — the same rule as the delete-package message.
        if let Some(comment) = &options.comment {
            validate_delete_message(comment)?;
        }
        let mut plan = format!("delete project {project}");
        if options.recursive {
            plan.push_str(" with all its packages");
        }
        plan.push_str(&delete_project_option_suffix(options));
        // The qualifier names the empty check live runs — with
        // `recursive` live skips that check, so the plan claims no
        // gap there.
        if !options.recursive {
            plan.push_str(" (unverified: dry-run does not check the project is empty)");
        }
        // The dry-run guard: in dry-run the delete is recorded in
        // the plan and nothing is deleted — not even the credentials
        // check runs, and the package list is not read. The plan
        // names the set options, including the comment: a plan that
        // hides it misstates the delete.
        Ok(dry_run.allow(&plan))
    }

    /// Delete project `project` on OBS (`DELETE /source/<project>`).
    /// Requires credentials; without them the call fails loudly
    /// before any request. In dry-run the delete is recorded in the
    /// plan and nothing is deleted — the guard answers before the method's internal credentials check, like `create_package`.
    ///
    /// An agent deletes a project to remove a scratch or superseded
    /// project and everything in it. The server deletes a non-empty
    /// project without complaint (it removes the packages after
    /// replying), so the must-be-empty guard is client-side: without
    /// `recursive` the packages are listed first and a project
    /// holding packages is refused. `force` ignores other projects
    /// depending on this one; `comment` is recorded on the delete.
    /// A set comment is validated before the dry-run guard — empty,
    /// longer than 2048 bytes, or containing control characters is
    /// refused, like the delete-package message — and the dry-run
    /// plan names it, truncated to its first 80 characters.
    ///
    /// The list-then-delete is best-effort, not atomic: a package
    /// created between the listing and the delete is deleted with
    /// the project anyway. There is no server-side conditional
    /// delete, so the window cannot be closed from the client; the
    /// guard only catches a project that already holds packages
    /// when it is listed.
    ///
    /// Success is the `<status code="ok"/>` body; any other body is a
    /// server error, never success. Deleting a project that does not
    /// exist reads as `NotFound` from the package-list read (or from
    /// the delete itself, when recursive).
    pub fn delete_project(
        &self,
        project: &str,
        options: &DeleteProjectOptions,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        if !Self::delete_project_plan(project, options, dry_run)? {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot delete a project without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        // The server deletes a non-empty project without complaint,
        // so the must-be-empty guard is client-side: list the
        // packages first and refuse a non-empty project without
        // `recursive`.
        if !options.recursive {
            let url = build_url(&self.base, &["source", project], &[]);
            let directory = self.http.get_with(&url, &self.credentials)?;
            let packages = parse_package_names(&directory)?;
            if !packages.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "project {project} contains packages; it must be empty before deleting it (use recursive to delete it with all its packages)"
                    ),
                ));
            }
        }
        let mut query: Vec<(&str, &str)> = Vec::new();
        if options.force {
            query.push(("force", "1"));
        }
        if let Some(comment) = &options.comment {
            query.push(("comment", comment));
        }
        let url = build_url(&self.base, &["source", project], &query);
        let body = self.http.delete(&url, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS delete response for project {project}"),
            ))
        }
    }

    /// Restore a deleted package on OBS (`POST
    /// /source/<project>/<package>?cmd=undelete`). Requires
    /// credentials; without them the call fails loudly before any
    /// request. In dry-run the restore is recorded in the plan and
    /// nothing is restored — the guard answers before the method's internal credentials check, like `create_package`.
    ///
    /// An agent restores a package it deleted by mistake (or that a
    /// cleanup deleted too eagerly): the server restores the package
    /// including its sources and meta — binaries are lost and
    /// rebuild. The server records 'package was undeleted' when no
    /// comment is given, so no comment is sent here. Restoring a
    /// package that already exists, or one that was never deleted,
    /// is refused by the server.
    ///
    /// Success is the `<status code="ok"/>` body; any other body is a
    /// server error, never success.
    ///
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses restoring a package into the package's devel
    /// project.
    pub fn undelete_package(
        &self,
        project: &str,
        package: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        validate_project_package(project, package)?;
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a restore the live path would refuse.
        refuse_devel_project_target(self, project, package, "undelete-package", bypass)?;
        // The dry-run guard: in dry-run the restore is recorded in
        // the plan and nothing is restored — not even the credentials
        // check runs.
        if !dry_run.allow(&format!(
            "restore deleted package {project}/{package}{}",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "cannot restore a deleted package without OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let url = build_url(
            &self.base,
            &["source", project, package],
            &[("cmd", "undelete")],
        );
        let body = self.http.post(&url, "", &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS undelete response for package {project}/{package}"),
            ))
        }
    }

    /// Validate a project-restore request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live restore should run.
    pub(crate) fn undelete_project_plan(
        project: &str,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        // The dry-run guard: in dry-run the restore is recorded in
        // the plan and nothing is restored — not even the credentials
        // check runs.
        Ok(dry_run.allow(&format!("restore deleted project {project}")))
    }

    /// Restore a deleted project on OBS (`POST
    /// /source/<project>?cmd=undelete`). Requires credentials; without
    /// them the call fails loudly before any request. In dry-run the
    /// restore is recorded in the plan and nothing is restored — the
    /// guard answers before the method's internal credentials check, like `create_package`.
    ///
    /// An agent restores a project it deleted by mistake: the server
    /// restores the project including its packages' sources and meta
    /// — binaries are lost and rebuild. The server records 'project
    /// was undeleted' when no comment is given, so no comment is sent
    /// here. Restoring a project that already exists, or one that was
    /// never deleted, is refused by the server.
    ///
    /// Success is the `<status code="ok"/>` body; any other body is a
    /// server error, never success.
    pub fn undelete_project(&self, project: &str, dry_run: &DryRun) -> Result<(), GeectlError> {
        if !Self::undelete_project_plan(project, dry_run)? {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "cannot restore a deleted project without OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let url = build_url(&self.base, &["source", project], &[("cmd", "undelete")]);
        let body = self.http.post(&url, "", &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS undelete response for project {project}"),
            ))
        }
    }

    /// Aggregate a package's binaries into another package on OBS:
    /// PUT an `_aggregate` file naming the source, so the target
    /// ships the source's built binaries under its own name. When
    /// the target is new (or only exists through a project link),
    /// its meta is copied from the source meta without the source's
    /// scmsync — keeping it would block creating the `_aggregate`
    /// file; an existing target keeps its own meta. An `_aggregate`
    /// file that already exists is refused before anything is
    /// written. The repository mapping is not validated here: the
    /// server marks the aggregate broken at build time when a
    /// mapped repository does not exist. A source and target that
    /// are the same package are refused. `force` bypasses the
    /// opt-in devel-project write guard. Success is the revision
    /// document on the `_aggregate` PUT; any other body is a server
    /// error. Requires credentials. In dry-run the aggregate is
    /// recorded in the plan and nothing is aggregated — the plan is
    /// client-free, like `create_package`; the devel-project guard
    /// is a live-only server read.
    /// Validate an aggregate-package request and note its dry-run
    /// plan: client-free: the CLI resolves credentials before
    /// calling it. Returns whether the live aggregate should
    /// run. The devel-project guard is a server read, so it stays
    /// in the live method — the plan notes the aggregation from
    /// local state only.
    pub(crate) fn aggregate_package_plan(
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        options: &AggregateOptions,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_obs_names(&[
            ("project", source_project),
            ("package", source_package),
            ("project", target_project),
            ("package", target_package),
        ])?;
        for (source, target) in &options.repository_map {
            validate_obs_names(&[("repository", source), ("repository", target)])?;
        }
        if source_project == target_project && source_package == target_package {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "cannot aggregate a package into itself",
            ));
        }
        // The CLI resolves credentials before calling this; the
        // plan itself reads no server.
        Ok(dry_run.allow(&format!(
            "aggregate package {source_project}/{source_package} into {target_project}/{target_package}{} (unverified: dry-run does not read source/target meta; live refuses an existing _aggregate or a missing source)",
            aggregate_option_suffix(options),
        )))
    }

    pub fn aggregate_package(
        &self,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        options: &AggregateOptions,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        if !Self::aggregate_package_plan(
            source_project,
            source_package,
            target_project,
            target_package,
            options,
            dry_run,
        )? {
            return Ok(());
        }
        // The opt-in devel-project guard runs after the plan note:
        // it reads the server, so it belongs to the live path — a
        // dry-run plan notes the aggregation from local state only
        // and never resolves credentials for the guard.
        refuse_devel_project_target(
            self,
            target_project,
            target_package,
            "aggregate-package",
            options.force,
        )?;
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "cannot aggregate a package without OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let source_url = build_url(
            &self.base,
            &["source", source_project, source_package, "_meta"],
            &[],
        );
        let source_meta = self.http.get_with(&source_url, &self.credentials)?;
        let target_url = build_url(
            &self.base,
            &["source", target_project, target_package, "_meta"],
            &[],
        );
        let target_meta = match self.http.get_with(&target_url, &self.credentials) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        // The target meta is built from the source meta when the
        // target does not exist yet, or when the target only exists
        // through a project link (its meta names another project):
        // the shadow must not supply the target's meta.
        let (mut doc, put_meta) = match &target_meta {
            Some(meta) => {
                let doc = XmlDoc::parse(meta)?;
                if doc.root_attr("project").as_deref() == Some(target_project) {
                    (doc, false)
                } else {
                    (
                        build_link_meta(&source_meta, target_project, target_package)?,
                        true,
                    )
                }
            }
            None => (
                build_link_meta(&source_meta, target_project, target_package)?,
                true,
            ),
        };
        if options.disable_publish {
            doc.replace_or_insert_element("publish", "<publish><disable/></publish>")?;
        }
        // Refuse an existing `_aggregate` before writing anything:
        // a refusal leaves nothing changed.
        let aggregate_url = build_url(
            &self.base,
            &["source", target_project, target_package, "_aggregate"],
            &[],
        );
        match self.http.get_with(&aggregate_url, &self.credentials) {
            Ok(_) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "package {target_project}/{target_package} already has an _aggregate file"
                    ),
                ));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let rendered = doc.render();
        if put_meta || target_meta.as_deref() != Some(rendered.as_str()) {
            let body = self.http.put(&target_url, &rendered, &self.credentials)?;
            if !parse_status_ok(&body) {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS meta response for package {target_project}/{target_package}"
                    ),
                ));
            }
        }
        let mut aggregate = format!(
            "<aggregatelist><aggregate project=\"{source_project}\"><package>{source_package}</package>"
        );
        if options.no_sources {
            aggregate.push_str("<nosources/>");
        }
        for (source, target) in &options.repository_map {
            aggregate.push_str(&format!(
                "<repository target=\"{target}\" source=\"{source}\"/>"
            ));
        }
        aggregate.push_str("</aggregate></aggregatelist>");
        let body = self
            .http
            .put_file(&aggregate_url, &aggregate, &self.credentials)?;
        if parse_revision(&body).is_none() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS aggregate response for package {target_project}/{target_package}"
                ),
            ));
        }
        Ok(())
    }

    /// Release a package's sources and binaries on OBS (`POST
    /// /source/<project>/<package>?cmd=release`). Requires
    /// credentials; without them the call fails loudly before any
    /// request. In dry-run the release is recorded in the plan and
    /// nothing is released — the guard answers before the method's internal credentials check, like `create_package`.
    ///
    /// An agent releases a package to transfer its sources and
    /// binaries to a release target without rebuilding them. The
    /// release is accepted either way — the server answers `ok` when
    /// it runs synchronously and `invoked` when it queues the release
    /// as a job — so the caller polls for the released binaries when
    /// it needs them, rather than assuming they landed.
    pub fn release_package(
        &self,
        project: &str,
        package: &str,
        options: &ReleaseOptions,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_project_package(project, package)?;
        validate_release_options(options)?;
        if !dry_run.allow(&format!(
            "release package {project}/{package}{} (unverified: dry-run does not check the package exists)",
            release_option_suffix(options),
        )) {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot release a package without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        self.release(
            &[project, package],
            options,
            &format!("release package {project}/{package}"),
        )
    }

    /// Release a whole project's sources and binaries on OBS (`POST
    /// /source/<project>?cmd=release`). Requires credentials; without
    /// them the call fails loudly before any request. In dry-run the
    /// release is recorded in the plan and nothing is released — the
    /// guard answers before the method's internal credentials check, like `create_package`.
    ///
    /// An agent releases a project to transfer all its packages'
    /// sources and binaries to a release target without rebuilding
    /// them. A project release is queued as a job unless `no_delay`
    /// is set, so the server answers `invoked` — the release lands
    /// asynchronously, and the caller polls for the released binaries
    /// when it needs them.
    pub fn release_project(
        &self,
        project: &str,
        options: &ReleaseOptions,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_obs_names(&[("project", project)])?;
        validate_release_options(options)?;
        if !dry_run.allow(&format!(
            "release project {project}{} (unverified: dry-run does not check the project exists)",
            release_option_suffix(options),
        )) {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot release a project without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        self.release(&[project], options, &format!("release project {project}"))
    }

    /// The shared release POST for the package and project forms.
    /// `path` is the source path segments, `what` names the release
    /// in errors.
    fn release(
        &self,
        path: &[&str],
        options: &ReleaseOptions,
        what: &str,
    ) -> Result<(), GeectlError> {
        let mut query: Vec<(&str, &str)> = vec![("cmd", "release")];
        if let Some(repository) = &options.repository {
            query.push(("repository", repository));
        }
        if let Some(architecture) = &options.architecture {
            query.push(("arch", architecture));
        }
        if let Some(target_project) = &options.target_project {
            query.push(("target_project", target_project));
        }
        if let Some(target_repository) = &options.target_repository {
            query.push(("target_repository", target_repository));
        }
        if let Some(set_release) = &options.set_release {
            query.push(("setrelease", set_release));
        }
        if options.no_delay {
            query.push(("nodelay", "1"));
        }
        let mut segments = vec!["source"];
        segments.extend_from_slice(path);
        let url = build_url(&self.base, &segments, &query);
        let body = self.http.post(&url, "", &self.credentials)?;
        if parse_status_ok(&body) || parse_status_invoked(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS release response for {what}"),
            ))
        }
    }

    /// The shared source-command POST for the admin writes: `POST
    /// /source/<path>?<query>` with an empty body. `path` is the
    /// source path segments after `source`; `action` names the
    /// operation and `what` the target in errors. Success is the
    /// `<status code="ok"/>` body: any other body is a server
    /// error, never success.
    fn source_command(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
        action: &str,
        what: &str,
    ) -> Result<(), GeectlError> {
        let mut segments = vec!["source"];
        segments.extend_from_slice(path);
        let url = build_url(&self.base, &segments, query);
        let body = self.http.post(&url, "", &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS {action} response for {what}"),
            ))
        }
    }

    /// The lock/unlock target name: the package path when a package
    /// is named, the project otherwise. Shared by `lock` and
    /// `unlock` and their plan functions, so the plan and the
    /// live error name the same target.
    fn lock_target(project: &str, package: Option<&str>) -> String {
        match package {
            Some(package) => format!("package {project}/{package}"),
            None => format!("project {project}"),
        }
    }

    /// Validate a lock request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live lock should run.
    pub(crate) fn lock_plan(
        project: &str,
        package: Option<&str>,
        message: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        if let Some(package) = package {
            validate_obs_names(&[("package", package)])?;
        }
        Ok(dry_run.allow(&format!(
            "lock {}{}",
            Self::lock_target(project, package),
            plan_message_suffix(message)
        )))
    }

    /// Lock a project, or a package in it, on OBS. A project lock
    /// posts `POST /source/<project>?cmd=lock`, with
    /// `&comment=<message>` when a message is given: the server
    /// records the comment on the lock (`Project#command_lock`).
    /// A package lock posts `POST
    /// /source/<project>/<package>?cmd=set_flag&flag=lock&status=enable`,
    /// with `&comment=<message>` when a message is given — there
    /// is no package-scope `lock` command, so the message is sent
    /// but the server does not record it, exactly as osc does.
    /// Requires credentials; without them the call fails loudly
    /// before any request. In dry-run the lock is recorded in the
    /// plan and nothing is locked — the guard answers before the method's internal credentials check, like `create_package`. The plan names a
    /// truncated message, like the delete message.
    ///
    /// An agent locks a project or package to freeze it against
    /// changes while a release or a maintenance incident is in
    /// flight. A message is optional: osc leaves the lock message
    /// optional, while unlock requires one.
    pub fn lock(
        &self,
        project: &str,
        package: Option<&str>,
        message: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        if !Self::lock_plan(project, package, message, dry_run)? {
            return Ok(());
        }
        let what = Self::lock_target(project, package);
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot lock {what} without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let path: Vec<&str> = match package {
            Some(package) => vec![project, package],
            None => vec![project],
        };
        // A project lock uses the server's project-only `cmd=lock`
        // handler, which records the comment; a package lock sets
        // the flag with `set_flag`, the only package path — the
        // message is sent but not recorded.
        let message = message.filter(|message| !message.is_empty());
        let query: Vec<(&str, &str)> = match package {
            None => {
                let mut query: Vec<(&str, &str)> = vec![("cmd", "lock")];
                if let Some(message) = message {
                    query.push(("comment", message));
                }
                query
            }
            Some(_) => {
                let mut query: Vec<(&str, &str)> =
                    vec![("cmd", "set_flag"), ("flag", "lock"), ("status", "enable")];
                if let Some(message) = message {
                    query.push(("comment", message));
                }
                query
            }
        };
        self.source_command(&path, &query, "lock", &what)
    }

    /// Validate an unlock request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live unlock should run.
    pub(crate) fn unlock_plan(
        project: &str,
        package: Option<&str>,
        message: &str,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_obs_names(&[("project", project)])?;
        if let Some(package) = package {
            validate_obs_names(&[("package", package)])?;
        }
        if message.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "unlock needs a message: the server requires a comment",
            ));
        }
        Ok(dry_run.allow(&format!(
            "unlock {}{}",
            Self::lock_target(project, package),
            plan_message_suffix(Some(message))
        )))
    }

    /// Unlock a project, or a package in it, on OBS (`POST
    /// /source/<project>[<package>]?cmd=unlock&comment=<message>`).
    /// Requires credentials; without them the call fails loudly
    /// before any request. In dry-run the unlock is recorded in
    /// the plan and nothing is unlocked — the guard answers before the method's internal credentials check, like `create_package`. The plan
    /// names a truncated message, like the delete message.
    ///
    /// An agent unlocks a project or package it locked, to let
    /// changes flow again. The comment is required: the server
    /// refuses an unlock without one (`params.require(:comment)`),
    /// and osc prompts for it in an editor when `-m` is absent —
    /// geectl has no editor, so the caller supplies the message.
    /// Unlocking a package that is not locked fails on the server
    /// (`NotLocked`); the library does not pre-check the flag.
    pub fn unlock(
        &self,
        project: &str,
        package: Option<&str>,
        message: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        if !Self::unlock_plan(project, package, message, dry_run)? {
            return Ok(());
        }
        let what = Self::lock_target(project, package);
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot unlock {what} without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let query: Vec<(&str, &str)> = vec![("cmd", "unlock"), ("comment", message)];
        let path: Vec<&str> = match package {
            Some(package) => vec![project, package],
            None => vec![project],
        };
        self.source_command(&path, &query, "unlock", &what)
    }

    /// Add the channels defined for a project, or for one package
    /// in it, on OBS (`POST
    /// /source/<project>[<package>]?cmd=addchannels`, with
    /// `&mode=enable_all` or `&mode=skip_disabled` when set).
    /// Requires credentials; without them the call fails loudly
    /// before any request. In dry-run the addition is recorded in
    /// the plan and nothing is added — the guard answers before the method's internal credentials check, like `create_package`.
    ///
    /// An agent adds channels to pull a linked project's channel
    /// packages into the project, with the repositories that build
    /// them. The source link target is what the server looks the
    /// channels up from; a project or package with no channels
    /// defined is a no-op that still answers ok. `enable_all` and
    /// `skip_disabled` are mutually exclusive, like osc.
    pub fn add_channels(
        &self,
        project: &str,
        package: Option<&str>,
        options: &AddChannelsOptions,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_obs_names(&[("project", project)])?;
        if let Some(package) = package {
            validate_obs_names(&[("package", package)])?;
        }
        validate_add_channels_options(options)?;
        let what = match package {
            Some(package) => format!("package {project}/{package}"),
            None => format!("project {project}"),
        };
        if !dry_run.allow(&format!(
            "add channels to {what}{}",
            add_channels_option_suffix(options)
        )) {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "cannot add channels to {what} without OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let mut query: Vec<(&str, &str)> = vec![("cmd", "addchannels")];
        if options.enable_all {
            query.push(("mode", "enable_all"));
        }
        if options.skip_disabled {
            query.push(("mode", "skip_disabled"));
        }
        let path: Vec<&str> = match package {
            Some(package) => vec![project, package],
            None => vec![project],
        };
        self.source_command(&path, &query, "addchannels", &what)
    }

    /// Add the maintained containers for a package on OBS (`POST
    /// /source/<project>/<package>?cmd=addcontainers`, with
    /// `&extend_package_names=1` when set). Requires credentials;
    /// without them the call fails loudly before any request. In
    /// dry-run the addition is recorded in the plan and nothing is
    /// added — the guard answers before the method's internal credentials check, like
    /// `create_package`.
    ///
    /// An agent adds containers to register every maintained
    /// container image built from the package's sources. The
    /// package is required: the server looks the containers up
    /// from the package's origin.
    pub fn add_containers(
        &self,
        project: &str,
        package: &str,
        options: &AddContainersOptions,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_obs_names(&[("project", project)])?;
        validate_obs_names(&[("package", package)])?;
        let suffix = if options.extend_package_names {
            " (extend package names)"
        } else {
            ""
        };
        if !dry_run.allow(&format!(
            "add containers to package {project}/{package}{suffix}"
        )) {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!(
                    "cannot add containers to package {project}/{package} without OBS credentials {OBS_CREDENTIALS_HINT}"
                ),
            ));
        }
        let mut query: Vec<(&str, &str)> = vec![("cmd", "addcontainers")];
        if options.extend_package_names {
            query.push(("extend_package_names", "1"));
        }
        self.source_command(
            &[project, package],
            &query,
            "addcontainers",
            &format!("package {project}/{package}"),
        )
    }

    /// Validate a token-create request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live create should run.
    pub(crate) fn create_token_plan(
        options: &CreateTokenOptions,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        for (label, value) in [
            ("project", options.project.as_deref()),
            ("package", options.package.as_deref()),
        ] {
            if let Some(value) = value
                && !valid_obs_name(value)
            {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        if options.project.is_some() != options.package.is_some() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a token is scoped to a package or global: project and package go together",
            ));
        }
        let description = options.description.as_deref().filter(|d| !d.is_empty());
        if let Some(description) = description
            && description.chars().count() > 64
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("token description is at most 64 characters: {description:?}"),
            ));
        }
        let scm_token = options
            .scm_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        if options.scm_token.is_some() && scm_token.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "an SCM token must not be empty or whitespace-only".to_string(),
            ));
        }
        if scm_token.is_some() && options.operation != super::TokenOperation::Workflow {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "an SCM token only applies to workflow tokens: --operation workflow".to_string(),
            ));
        }
        Ok(dry_run.allow(&create_token_plan(options)))
    }

    /// Create an operation-scoped trigger token for the
    /// authenticated user (`POST /person/<login>/token`), and return
    /// the id and the secret it was created with. The secret is
    /// returned once, at creation: the server never shows it again.
    /// Requires Basic credentials: an API token carries no username,
    /// and the token belongs to a login, so a Bearer <redacted> fails
    /// closed before any request. In dry-run the creation is recorded
    /// in the plan and nothing is created — the CLI resolves
    /// credentials before calling this, and the plan itself reads no
    /// server.
    ///
    /// The project and the package go together: both scope the token
    /// to a package, neither leaves it global. A package without a
    /// project is refused, and a project without a package is refused
    /// too: the server would silently drop a lone project and create
    /// a global token. The description is at most 64 characters,
    /// like the server's validation. An SCM token only applies to
    /// workflow tokens: any other operation is refused, since no other
    /// token type reads the value — passing it would look like it
    /// worked and do nothing. An empty SCM token is refused too.
    pub fn create_token(
        &self,
        options: &CreateTokenOptions,
        dry_run: &DryRun,
    ) -> Result<Option<CreatedToken>, GeectlError> {
        if !Self::create_token_plan(options, dry_run)? {
            return Ok(None);
        }
        let description = options.description.as_deref().filter(|d| !d.is_empty());
        let scm_token = options
            .scm_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot create a token without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let Some(login) = self.credentials.username() else {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                "creating a token requires an OBS username — an API token carries no username (unset the OBS API key first, then set GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE)",
            ));
        };
        let mut query: Vec<(&str, &str)> =
            vec![("cmd", "create"), ("operation", options.operation.as_str())];
        if let Some(project) = &options.project {
            query.push(("project", project));
        }
        if let Some(package) = &options.package {
            query.push(("package", package));
        }
        if let Some(description) = description {
            query.push(("description", description));
        }
        if let Some(scm_token) = scm_token {
            query.push(("scm_token", scm_token));
        }
        let url = build_url(&self.base, &["person", login, "token"], &query);
        let body = self.http.post(&url, "", &self.credentials)?;
        let (id, token) = parse_created_token(&body)?;
        Ok(Some(CreatedToken {
            id,
            token,
            operation: options.operation,
            project: options.project.clone(),
            package: options.package.clone(),
            description: description.map(str::to_string),
        }))
    }

    /// List the authenticated user's operation-scoped tokens
    /// (`GET /person/<login>/token`). Requires Basic credentials:
    /// an API token carries no username, and the tokens belong to
    /// a login, so a Bearer <redacted> fails closed before any request.
    /// The list carries each token's secret, like `osc token`.
    pub fn list_tokens(&self) -> Result<Vec<TokenEntry>, GeectlError> {
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot list tokens without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let Some(login) = self.credentials.username() else {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                "listing tokens requires an OBS username — an API token carries no username (unset the OBS API key first, then set GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE)",
            ));
        };
        let url = build_url(&self.base, &["person", login, "token"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_token_list(&body)
    }

    /// Note a token-delete dry-run plan: client-free; the CLI
    /// resolves credentials before calling it. Returns whether the live
    /// delete should run.
    pub(crate) fn delete_token_plan(id: u64, dry_run: &DryRun) -> Result<bool, GeectlError> {
        Ok(dry_run.allow(&format!("delete token {id}")))
    }

    /// Delete one of the authenticated user's operation-scoped
    /// tokens (`DELETE /person/<login>/token/<id>`). Requires Basic
    /// credentials: an API token carries no username, and the token
    /// belongs to a login, so a Bearer <redacted> fails closed before
    /// any request. In dry-run the deletion is recorded in the plan
    /// and nothing is deleted — the guard answers before the method's internal credentials check, like `delete_package`.
    pub fn delete_token(&self, id: u64, dry_run: &DryRun) -> Result<(), GeectlError> {
        if !Self::delete_token_plan(id, dry_run)? {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot delete a token without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        let Some(login) = self.credentials.username() else {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                "deleting a token requires an OBS username — an API token carries no username (unset the OBS API key first, then set GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE)",
            ));
        };
        let url = build_url(
            &self.base,
            &["person", login, "token", &id.to_string()],
            &[],
        );
        let body = self.http.delete(&url, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS delete-token response for token {id}"),
            ))
        }
    }

    /// Validate a package-create-with-options request and note its
    /// dry-run plan: client-free; the CLI resolves credentials
    /// before calling it. Returns whether the live create
    /// should run.
    pub(crate) fn create_package_with_options_plan(
        project: &str,
        package: &str,
        title: &str,
        description: &str,
        options: &CreatePackageOptions,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_project_package(project, package)?;
        if let Some(scmsync) = &options.scmsync {
            validate_scmsync(scmsync)?;
        }
        Ok(dry_run.allow(&format!(
            "create package {project}/{package}{}{}",
            create_package_option_suffix(options),
            create_title_description_suffix(title, description),
        )))
    }

    /// Create package `package` in project `project` on OBS (`PUT
    /// /source/<project>/<package>/_meta`) with the given title and
    /// description, optionally wiring it to a git repository through
    /// `<scmsync>`. Requires credentials; without them the call fails
    /// loudly before any request. In dry-run the creation is recorded
    /// in the plan and nothing is created — the guard answers before the method's internal credentials check, like `create_package`.
    ///
    /// An agent creates the package it submits from — the branch
    /// package — and a git-backed package is created the same way, by
    /// naming its repository and branch in `scmsync`: the package
    /// then syncs its sources from git instead of holding uploaded
    /// files. That is the unified operation: one creation, OBS-native
    /// or git-backed, distinguished only by the `scmsync` option.
    ///
    /// Creating in a project whose own meta carries `<scmsync>` is
    /// refused: the project is git-managed, so its packages are
    /// created by the sync, not by hand. An existing package is
    /// refused unless `force` is set, so a re-run never silently
    /// overwrites the first creation. A scmsync without a `#fragment`
    /// is refused: the fragment names the branch to check out.
    /// Success is the `<status code="ok"/>` body: any other body is
    /// a server error, never success.
    pub fn create_package_with_options(
        &self,
        project: &str,
        package: &str,
        title: &str,
        description: &str,
        options: &CreatePackageOptions,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        if !Self::create_package_with_options_plan(
            project,
            package,
            title,
            description,
            options,
            dry_run,
        )? {
            return Ok(());
        }
        if !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot create a package without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        // A project managed in git creates its own packages through
        // the sync: refuse to create one by hand. The project must
        // exist — a missing project dies here, even with force.
        let project_url = build_url(&self.base, &["source", project, "_meta"], &[]);
        let project_meta = self.http.get_with(&project_url, &self.credentials)?;
        if XmlDoc::parse(&project_meta)?.child("scmsync").is_some() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot create a package in project {project}: the project is managed in git (its meta carries <scmsync>)"
                ),
            ));
        }
        let package_url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        if !options.force {
            match self.http.get_with(&package_url, &self.credentials) {
                Ok(_) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("package {project}/{package} already exists"),
                    ));
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        let scmsync = match &options.scmsync {
            Some(scmsync) => format!("<scmsync>{}</scmsync>", xml_escape(scmsync)),
            None => String::new(),
        };
        let meta = format!(
            "<package name=\"{}\" project=\"{}\"><title>{}</title><description>{}</description>{}</package>",
            xml_escape(package),
            xml_escape(project),
            xml_escape(title),
            xml_escape(description),
            scmsync,
        );
        // The PUT is the only step that can have applied: every
        // failure above it (invalid names, invalid scmsync, missing
        // credentials, a git-managed project, an already-existing
        // package, a failed project-meta read) happens before any
        // mutation. A lost PUT response leaves the outcome unknown,
        // so only a failed PUT carries the may-have-applied signal
        // — and only when the failure is ambiguous: a timeout, a
        // transient server error after retries, or a socket error
        // after connect, where the outcome is unknown. A network
        // error is pre-send by construction — the http layer maps
        // DNS, connection, and proxy failures there — so the
        // request never left and nothing applied. A definitive
        // refusal — a 4xx the server answered, a TLS failure —
        // proves nothing applied, so it carries no signal. A 429
        // is a definitive refusal on its own, but an earlier
        // ambiguous attempt already left the outcome unknown: the
        // transport carries that uncertainty onto the final error,
        // so a RateLimited final error can carry the signal too. A
        // redirect splits two ways: a ureq-level redirect failure
        // (too many redirects, a 307/308 with a body) maps to a
        // server error and carries the signal, while a 3xx
        // response is the server answering, so it carries no
        // signal. A non-ok body below is the server answering, so
        // the response is in hand rather than lost.
        let body = self
            .http
            .put(&package_url, &meta, &self.credentials)
            .map_err(|err| {
                // Only a lost response carries the signal. A
                // network error is pre-send (see above), so it
                // proves nothing applied. A socket error after
                // connect lands in ServerError — the outcome is
                // unknown, so it carries the signal, and the probe
                // settles it when it can; when it cannot, the
                // maybe-created path names the package.
                if matches!(err.kind(), ErrorKind::Timeout | ErrorKind::ServerError) {
                    err.with_may_have_applied()
                } else {
                    err
                }
            })?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS create-package response for package {project}/{package}"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debug::Debug;
    use crate::error::ErrorKind;
    use crate::obs::TokenOperation;
    use crate::obs::test_support::{
        ControllableRetryClock, FakeHttp, basic_credentials, run_test_in_subprocess,
        search_without_states,
    };
    const FOO_SPEC_PUT_URL: &str =
        "https://api.opensuse.org/source/home:alice/foo/foo.spec?rev=repository";
    const BLOB_TAR_GZ_PUT_URL: &str =
        "https://api.opensuse.org/source/home:alice/foo/blob.tar.gz?rev=repository";

    #[test]
    fn devel_project_extracted() {
        // The devel package differs from the queried package: the
        // pair must carry it, not just the project.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_project("openSUSE:Factory", "foo").unwrap(),
            Some(DevelRecord {
                project: "devel:languages:python".to_string(),
                package: "python-foo".to_string(),
                source: DevelSource::ObsMeta,
            })
        );
        // The read carries the client's credentials.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )]
        );
    }

    #[test]
    fn devel_project_missing_is_none() {
        // No devel in the meta, and the git index carries no
        // mapping for the package either: no record in either
        // index is None.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_project("openSUSE:Factory", "foo").unwrap(),
            None
        );
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    crate::obs::devel_packages::DEVEL_PACKAGES_URL.to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn devel_project_falls_back_to_the_git_index() {
        // No devel in the meta, but the git index maps the
        // package: the record answers, with the index named.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\nfoo devel:openSUSE:Factory\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_project("openSUSE:Factory", "foo").unwrap(),
            Some(DevelRecord {
                project: "devel:openSUSE:Factory".to_string(),
                package: "foo".to_string(),
                source: DevelSource::DevelPackages,
            })
        );
    }

    #[test]
    fn devel_project_prefers_meta_over_the_git_index() {
        // The meta records a devel and the file maps the package
        // elsewhere: the meta answers, and the file is never
        // fetched.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_project("openSUSE:Factory", "foo").unwrap(),
            Some(DevelRecord {
                project: "devel:languages:python".to_string(),
                package: "python-foo".to_string(),
                source: DevelSource::ObsMeta,
            })
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )]
        );
    }

    #[test]
    fn devel_project_skips_the_git_index_for_other_projects() {
        // The git index maps Factory packages only: a package in
        // another project with no recorded devel stays None
        // without a file fetch.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
            "<package name=\"foo\" project=\"devel:languages:python\"></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .devel_project("devel:languages:python", "foo")
                .unwrap(),
            None
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta".to_string(),
                true
            )]
        );
    }

    #[test]
    fn devel_project_git_index_entry_without_a_devel_is_none() {
        // A one-field line names a package with no devel project
        // recorded in the file: no record in either index is None.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "foo\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_project("openSUSE:Factory", "foo").unwrap(),
            None
        );
    }

    #[test]
    fn devel_project_git_index_failure_is_error_not_none() {
        // A failed fallback must never read as "no devel
        // mapping": the meta records none and the file cannot be
        // read, so the lookup errors instead of answering None.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.devel_project("openSUSE:Factory", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn devel_project_missing_package_is_none() {
        // A 404 means the package is not there, so it has no devel
        // mapping — that is None, not a failed lookup. Any other
        // failure stays an error (see the transport-failure test).
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_project("openSUSE:Factory", "foo").unwrap(),
            None
        );
    }

    #[test]
    fn devel_project_attribute_order_does_not_matter() {
        // The package attribute first: the pair must still be found.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel package=\"foo\" project=\"devel:languages:python\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_project("openSUSE:Factory", "foo").unwrap(),
            Some(DevelRecord {
                project: "devel:languages:python".to_string(),
                package: "foo".to_string(),
                source: DevelSource::ObsMeta,
            })
        );
    }

    #[test]
    fn devel_project_rejects_invalid_package_name_without_http() {
        // An invalid name is rejected before any request: no canned
        // response exists, so reaching the HTTP client would error
        // differently (FakeHttp: "no canned response").
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .devel_project("openSUSE:Factory", "foo/bar")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client
            .devel_project("openSUSE:Factory/x", "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn devel_project_malformed_body_is_error_not_none() {
        // A truncated 200 body must not read as "no devel mapping".
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\"",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.devel_project("openSUSE:Factory", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn devel_project_invalid_project_from_xml_is_error() {
        // The network-sourced project is validated at the source: a
        // name that cannot go into a URL is unexpected server data,
        // not a caller mistake — the caller-supplied package name
        // (see the invalid-package test above) is what InvalidInput
        // is for.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel/foo\" package=\"foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.devel_project("openSUSE:Factory", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn devel_project_invalid_package_from_xml_is_error() {
        // The package half is validated at the source too.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python/foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.devel_project("openSUSE:Factory", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn devel_project_without_package_defaults_to_queried_package() {
        // A `<devel>` element without a package attribute means the
        // devel package keeps this package's name: the pair carries
        // the queried package name.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_project("openSUSE:Factory", "foo").unwrap(),
            Some(DevelRecord {
                project: "devel:languages:python".to_string(),
                package: "foo".to_string(),
                source: DevelSource::ObsMeta,
            })
        );
    }

    #[test]
    fn default_submit_target_returns_the_recorded_devel_pair() {
        // A branch source defaults to the recorded devel project
        // and package of its package in Factory.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .default_submit_target("home:alice:branches:devel:languages:python", "foo", "foo",)
                .unwrap(),
            Some((
                "devel:languages:python".to_string(),
                "python-foo".to_string()
            ))
        );
    }

    #[test]
    fn default_submit_target_returns_factory_for_the_recorded_devel() {
        // The source IS the recorded devel project and package: the
        // target is Factory, never the source itself.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .default_submit_target("devel:languages:python", "foo", "foo")
                .unwrap(),
            Some(("openSUSE:Factory".to_string(), "foo".to_string()))
        );
    }

    #[test]
    fn default_submit_target_is_none_without_a_recorded_devel() {
        // No devel recorded for the package, in the meta or in
        // the git index: no default, the caller names the target
        // explicitly.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .default_submit_target("home:alice:branches:foo", "foo", "foo")
                .unwrap(),
            None
        );
    }

    #[test]
    fn default_submit_target_reads_the_record_for_the_factory_package() {
        // A rename keeps its Factory name: the source package is
        // `python-foo`, the Factory package is `foo`, so the record is
        // read for `foo` — reading it for the source name would 404.
        // The recorded pair still stands; the caller overrides the
        // package with the explicit target package.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .default_submit_target(
                    "home:alice:branches:devel:languages:python",
                    "python-foo",
                    "foo",
                )
                .unwrap(),
            Some((
                "devel:languages:python".to_string(),
                "python-foo".to_string()
            ))
        );
    }

    #[test]
    fn devel_project_transport_failure_is_error_not_none() {
        // A failed lookup must never read as "no devel mapping": no
        // canned response is a transport error, not None.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.devel_project("openSUSE:Factory", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn devel_version_reads_the_spec() {
        // The spec is read from the devel package, whose name differs
        // from the queried package here.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/python-foo/python-foo.spec",
                "Name: python-foo\nVersion: 2.0\nRelease: 1\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_version("foo").unwrap(),
            Some("2.0".to_string())
        );
    }

    #[test]
    fn devel_version_none_when_no_devel_project() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "qux devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(client.devel_version("foo").unwrap(), None);
    }

    #[test]
    fn devel_version_missing_spec_is_not_found() {
        // The devel package carries no spec: the spec read 404s, and
        // that is an error, not None — None covers no mapping or a
        // spec with no Version only.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/python-foo/python-foo.spec",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.devel_version("foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn devel_version_rejects_invalid_project_from_xml() {
        // A project name from network XML is validated too: a value
        // that cannot be a project name is unexpected server data,
        // not a caller mistake, so it errors rather than being
        // interpolated into a URL.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"weird/project\" package=\"foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.devel_version("foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn package_spec_version_reads_the_spec_authenticated() {
        // With credentials the spec reads through the authenticated
        // route, so a hidden package reads too.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
            b"Name: foo\nVersion: 2.0\nRelease: 1\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_spec_version("devel:languages:python", "foo")
                .unwrap(),
            SpecVersion::Present(Some("2.0".to_string()))
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec".to_string(),
                true
            )]
        );
    }

    #[test]
    fn package_spec_version_reads_the_spec() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
            "Name: foo\nVersion: 2.0\nRelease: 1\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_spec_version("devel:languages:python", "foo")
                .unwrap(),
            SpecVersion::Present(Some("2.0".to_string()))
        );
    }

    #[test]
    fn package_spec_version_absent_when_the_package_is_not_there() {
        // The spec read 404s and the expanded listing 404s too:
        // the package does not exist for this caller.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_spec_version("devel:languages:python", "foo")
                .unwrap(),
            SpecVersion::Absent
        );
    }

    #[test]
    fn package_spec_version_falls_back_to_the_one_spec_in_the_listing() {
        // The spec kept another name after a rename: the direct
        // read 404s, and the expanded listing names the one spec
        // the package carries.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/bar.spec",
                "Name: bar\nVersion: 3.0\nRelease: 1\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_spec_version("devel:languages:python", "foo")
                .unwrap(),
            SpecVersion::Present(Some("3.0".to_string()))
        );
    }

    #[test]
    fn package_spec_version_no_spec_when_the_package_carries_none() {
        // The package exists but carries no spec at all: present
        // but unreadable, not absent — and distinct from a spec
        // that exists without a `Version:`.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.tar.gz\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_spec_version("devel:languages:python", "foo")
                .unwrap(),
            SpecVersion::NoSpec
        );
    }

    #[test]
    fn package_spec_version_refuses_several_specs_with_no_name_match() {
        // Several spec files, none named after the package: the
        // Version is ambiguous, so the read refuses instead of
        // guessing a file.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"baz.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .package_spec_version("devel:languages:python", "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("\"bar.spec\", \"baz.spec\""),
            "{}",
            err.context
        );
    }

    #[test]
    fn package_versions_reads_every_supported_product() {
        // The stub list pins the canonical product list: a product
        // added to SUPPORTED_PRODUCTS without a stub fails the call
        // on the missing canned response.
        let cases = [
            ("openSUSE:Factory", "2.0"),
            ("openSUSE:Leap:16.0", "1.9"),
            ("openSUSE:Leap:16.1", "1.9"),
            ("openSUSE:Backports:SLE-16.0", "1.8"),
            ("openSUSE:Backports:SLE-16.1", "1.8"),
            ("openSUSE:Backports:SLE-15-SP7", "1.7"),
            ("openSUSE:Backports:SLE-15-SP7:Update", "1.7"),
            ("SUSE:SLFO:1.2", "1.9"),
            ("SUSE:SLFO:1.3", "1.9"),
        ];
        let mut http = FakeHttp::new();
        for (product, version) in &cases {
            http = http.with_get(
                &format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1"),
                &format!("Name: foo\nVersion: {version}\nRelease: 1\n"),
            );
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.package_versions("foo").unwrap(),
            cases
                .iter()
                .map(|&(product, version)| ProductVersion {
                    product: product.to_string(),
                    version: Some(version.to_string()),
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn package_versions_missing_product_reports_no_version() {
        // A product that does not carry the package reports no
        // version, as does a spec that carries no Version; the
        // other products still read.
        let mut http = FakeHttp::new();
        for product in SUPPORTED_PRODUCTS {
            let url = format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1");
            if *product == "openSUSE:Leap:16.0" {
                http = http.with_get_error(&url, ErrorKind::NotFound);
                // The listing 404s too: the product does not carry
                // the package at all, so the renamed-spec fallback
                // reports no version.
                http = http.with_get_error(
                    &format!("https://api.opensuse.org/source/{product}/foo?expand=1"),
                    ErrorKind::NotFound,
                );
                // The product itself exists, so the probe answers 200
                // and the product reports no version.
                http = http.with_get(
                    &format!("https://api.opensuse.org/source/{product}/_meta"),
                    PROJECT_META_FIXTURE,
                );
            } else if *product == "SUSE:SLFO:1.3" {
                http = http.with_get(&url, "Name: foo\nRelease: 1\n");
            } else {
                http = http.with_get(&url, "Name: foo\nVersion: 1.0\nRelease: 1\n");
            }
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let versions = client.package_versions("foo").unwrap();
        assert_eq!(versions.len(), SUPPORTED_PRODUCTS.len());
        for entry in &versions {
            match entry.product.as_str() {
                "openSUSE:Leap:16.0" | "SUSE:SLFO:1.3" => {
                    assert_eq!(entry.version, None)
                }
                _ => assert_eq!(entry.version.as_deref(), Some("1.0")),
            }
        }
    }

    #[test]
    fn package_versions_transport_failure_is_an_error() {
        // A lookup that fails any other way than a 404 fails the
        // whole call: a partial matrix must never read as complete.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?expand=1",
                "Name: foo\nVersion: 2.0\nRelease: 1\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec?expand=1",
                ErrorKind::NetworkError,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.package_versions("foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        // The Leap stub is live: the call reached it after the
        // Factory read, and nothing else was requested.
        assert!(http.get_calls().is_empty());
        // Both spec reads go through `get_bytes`, not `get`: the
        // Leap stub is live — the call reached it after the
        // Factory read — and nothing else was requested.
        assert_eq!(
            http.get_bytes_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?expand=1"
                        .to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec?expand=1"
                        .to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn package_versions_rejects_an_invalid_package_name() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.package_versions("foo bar").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn package_versions_finds_a_renamed_spec() {
        // A package whose spec kept the old name after a rename
        // still reports its version — here behind a link, so the
        // listing is the expanded one: the `{package}.spec` read
        // 404s, so the leaf lists the package and reads the single
        // `.spec` it finds instead of reporting no version for a
        // product that carries the package.
        let mut http = FakeHttp::new();
        for product in SUPPORTED_PRODUCTS {
            let spec_url =
                format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1");
            if *product == "openSUSE:Leap:16.0" {
                http = http.with_get_error(&spec_url, ErrorKind::NotFound);
                http = http.with_get(
                    &format!("https://api.opensuse.org/source/{product}/foo?expand=1"),
                    "<directory name=\"foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><linkinfo project=\"openSUSE:Backports:SLE-16.0\" package=\"foo\" srcmd5=\"dddddddddddddddddddddddddddddddd\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/><entry name=\"bar.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
                );
                http = http.with_get(
                    &format!("https://api.opensuse.org/source/{product}/foo/bar.spec?expand=1"),
                    "Name: foo\nVersion: 1.5\nRelease: 1\n",
                );
            } else {
                http = http.with_get(&spec_url, "Name: foo\nVersion: 1.0\nRelease: 1\n");
            }
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let versions = client.package_versions("foo").unwrap();
        for entry in &versions {
            if entry.product == "openSUSE:Leap:16.0" {
                assert_eq!(entry.version.as_deref(), Some("1.5"));
            } else {
                assert_eq!(entry.version.as_deref(), Some("1.0"));
            }
        }
    }

    #[test]
    fn package_versions_multiple_specs_is_an_error() {
        // Several `.spec` files name no single version: the call
        // fails instead of guessing one.
        let mut http = FakeHttp::new();
        for product in SUPPORTED_PRODUCTS {
            let spec_url =
                format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1");
            if *product == "openSUSE:Leap:16.0" {
                http = http.with_get_error(&spec_url, ErrorKind::NotFound);
                http = http.with_get(
                    &format!("https://api.opensuse.org/source/{product}/foo?expand=1"),
                    "<directory name=\"foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/><entry name=\"baz.spec\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>",
                );
            } else {
                http = http.with_get(&spec_url, "Name: foo\nVersion: 1.0\nRelease: 1\n");
            }
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.package_versions("foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("\"bar.spec\", \"baz.spec\""),
            "{}",
            err.context
        );
    }

    #[test]
    fn package_versions_stale_renamed_spec_is_an_error() {
        // The listing named exactly one `.spec`, so the product
        // carries the package — if that spec 404s on the read, the
        // listing went stale between the two calls, and the call
        // fails instead of reporting no version for a product that
        // carries the package.
        let mut http = FakeHttp::new();
        for product in SUPPORTED_PRODUCTS {
            let spec_url =
                format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1");
            if *product == "openSUSE:Leap:16.0" {
                http = http.with_get_error(&spec_url, ErrorKind::NotFound);
                http = http.with_get(
                    &format!("https://api.opensuse.org/source/{product}/foo?expand=1"),
                    "<directory name=\"foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
                );
                http = http.with_get_error(
                    &format!("https://api.opensuse.org/source/{product}/foo/bar.spec?expand=1"),
                    ErrorKind::NotFound,
                );
            } else {
                http = http.with_get(&spec_url, "Name: foo\nVersion: 1.0\nRelease: 1\n");
            }
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.package_versions("foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn package_versions_reads_authenticated_with_credentials() {
        // With credentials the reads keep them: the primary read and
        // the renamed-spec fallback both go through the authenticated
        // expanded route, so a hidden package reads too — and a
        // renamed spec behind a link reads through the expanded
        // fallback instead of failing the matrix on a stale listing.
        let mut http = FakeHttp::new();
        for product in SUPPORTED_PRODUCTS {
            let spec_url =
                format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1");
            if *product == "openSUSE:Leap:16.0" {
                http = http.with_get_error(&spec_url, ErrorKind::NotFound);
                http = http.with_get(
                    &format!("https://api.opensuse.org/source/{product}/foo?expand=1"),
                    "<directory name=\"foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><linkinfo project=\"openSUSE:Backports:SLE-16.0\" package=\"foo\" srcmd5=\"dddddddddddddddddddddddddddddddd\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/><entry name=\"bar.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
                );
                http = http.with_get(
                    &format!("https://api.opensuse.org/source/{product}/foo/bar.spec?expand=1"),
                    "Name: foo\nVersion: 1.5\nRelease: 1\n",
                );
            } else {
                http = http.with_get(&spec_url, "Name: foo\nVersion: 1.0\nRelease: 1\n");
            }
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let versions = client.package_versions("foo").unwrap();
        for entry in &versions {
            if entry.product == "openSUSE:Leap:16.0" {
                assert_eq!(entry.version.as_deref(), Some("1.5"));
            } else {
                assert_eq!(entry.version.as_deref(), Some("1.0"));
            }
        }
    }

    #[test]
    fn package_versions_dead_product_is_an_error() {
        // A SUPPORTED_PRODUCTS entry the server has no project for
        // fails the call instead of reading as an absent package:
        // the spec read and the listing both 404, and the product
        // meta 404s too.
        let mut http = FakeHttp::new();
        for product in SUPPORTED_PRODUCTS {
            let spec_url =
                format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1");
            if *product == "openSUSE:Leap:16.0" {
                http = http.with_get_error(&spec_url, ErrorKind::NotFound);
                http = http.with_get_error(
                    &format!("https://api.opensuse.org/source/{product}/foo?expand=1"),
                    ErrorKind::NotFound,
                );
                http = http.with_get_error(
                    &format!("https://api.opensuse.org/source/{product}/_meta"),
                    ErrorKind::NotFound,
                );
            } else {
                http = http.with_get(&spec_url, "Name: foo\nVersion: 1.0\nRelease: 1\n");
            }
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.package_versions("foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("openSUSE:Leap:16.0"),
            "{}",
            err.context
        );
    }

    #[test]
    fn package_versions_dead_product_is_an_error_with_credentials() {
        // The same dead-product failure with credentials held: the
        // authenticated meta 404 means the product is really gone.
        let mut http = FakeHttp::new();
        for product in SUPPORTED_PRODUCTS {
            let spec_url =
                format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1");
            if *product == "openSUSE:Leap:16.0" {
                http = http.with_get_error(&spec_url, ErrorKind::NotFound);
                http = http.with_get_error(
                    &format!("https://api.opensuse.org/source/{product}/foo?expand=1"),
                    ErrorKind::NotFound,
                );
                http = http.with_get_error(
                    &format!("https://api.opensuse.org/source/{product}/_meta"),
                    ErrorKind::NotFound,
                );
                http = http.with_get_error(
                    &format!("https://api.opensuse.org/source/{product}/_meta"),
                    ErrorKind::NotFound,
                );
            } else {
                http = http.with_get(&spec_url, "Name: foo\nVersion: 1.0\nRelease: 1\n");
            }
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.package_versions("foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("openSUSE:Leap:16.0"),
            "{}",
            err.context
        );
    }

    #[test]

    fn package_versions_absent_package_reports_no_version_with_credentials() {
        // A product whose project exists for this caller but
        // whose package is absent reports no version instead of
        // failing: the authenticated meta read sees the project,
        // the spec and directory reads 404.
        let mut http = FakeHttp::new();
        for product in SUPPORTED_PRODUCTS {
            let spec_url =
                format!("https://api.opensuse.org/source/{product}/foo/foo.spec?expand=1");
            if *product == "openSUSE:Leap:16.0" {
                http = http.with_get_error(&spec_url, ErrorKind::NotFound);
                http = http.with_get_error(
                    &format!("https://api.opensuse.org/source/{product}/foo?expand=1"),
                    ErrorKind::NotFound,
                );
                http = http.with_get(
                    &format!("https://api.opensuse.org/source/{product}/_meta"),
                    PROJECT_META_FIXTURE,
                );
            } else {
                http = http.with_get(&spec_url, "Name: foo\nVersion: 1.0\nRelease: 1\n");
            }
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let versions = client.package_versions("foo").unwrap();
        for entry in &versions {
            if entry.product == "openSUSE:Leap:16.0" {
                assert_eq!(entry.version, None);
            } else {
                assert_eq!(entry.version.as_deref(), Some("1.0"));
            }
        }
    }

    #[test]
    fn search_url_rejects_invalid_package_name() {
        // A quote in the name would break out of the XPath string literal.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.search_url("foo' or '1'='1").is_err());
        assert!(client.search_url("").is_err());
        assert!(client.search_url("foo bar").is_err());
        // Valid OBS names pass.
        assert!(client.search_url("python3-requests").is_ok());
        assert!(client.search_url("foo:bar").is_ok());
    }

    #[test]
    fn search_url_for_target_narrows_by_target_project() {
        // The hop-scoped search carries source and target in one
        // action predicate: a forward filing finds only an earlier
        // forward for the same hop, never the package-only set,
        // and a multi-action request cannot match by spreading the
        // hop across actions.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let url = client
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        assert_ne!(url, client.search_url("foo").unwrap());
        assert!(
            url.contains("openSUSE%3AFactory"),
            "scoped search URL names the target project: {url}"
        );
        assert!(
            url.contains("action%5Bsource%2F%40project%3D%27devel%3Alanguages%3Apython%27"),
            "the hop is scoped to one action: {url}"
        );
        assert!(
            client
                .search_url_for_target("devel:languages:python", "foo'", "openSUSE:Factory", "foo",)
                .is_err()
        );
        assert!(
            client
                .search_url_for_target("bad name", "foo", "openSUSE:Factory", "foo")
                .is_err()
        );
        assert!(
            client
                .search_url_for_target(
                    "devel:languages:python",
                    "foo",
                    "openSUSE:Factory",
                    "bad name",
                )
                .is_err()
        );
    }

    #[test]
    fn extract_spec_version_variants() {
        assert_eq!(
            extract_spec_version("Name: foo\nVersion: 1.2.3\nRelease: 1\n"),
            Some("1.2.3".to_string())
        );
        assert_eq!(extract_spec_version("Name: foo\nRelease: 1\n"), None);
        assert_eq!(
            extract_spec_version("Version: 2.0~rc1\n"),
            Some("2.0~rc1".to_string())
        );
        // rpm tag parsing, verified with rpmspec on rpm 6.1.0: rpm
        // skips leading whitespace, and rejects a multi-token
        // Version: outright — so the parser takes the first token
        // and a trailing comment never reaches the comparison.
        assert_eq!(
            extract_spec_version("Name: foo\n  Version: 1.2.3\nRelease: 1\n"),
            Some("1.2.3".to_string())
        );
        assert_eq!(
            extract_spec_version("Version: 1.2.3 # trailing comment\n"),
            Some("1.2.3".to_string())
        );
        // A macro Version: is reported literally: the leaf reads
        // the spec text without expanding macros, so `%{version}`
        // stays `%{version}` instead of resolving to a version.
        assert_eq!(
            extract_spec_version("Version: %{version}\n"),
            Some("%{version}".to_string())
        );
        assert_eq!(
            extract_spec_version("Version:\t1.2.3\n"),
            Some("1.2.3".to_string())
        );
        // A `Version:` inside `%changelog` prose is not a version:
        // the extractor stops where the spec ends.
        assert_eq!(
            extract_spec_version(
                "Name: foo\nVersion: 1.0\n%changelog\n* Mon Jan 01 2026 A <a@b.c>\n- Update to Version: 9.9\n"
            ),
            Some("1.0".to_string())
        );
        assert_eq!(extract_spec_version("%changelog\n- Version: 9.9\n"), None);
        // First occurrence wins.
        assert_eq!(
            extract_spec_version("Version: 1.0\nVersion: 2.0\n"),
            Some("1.0".to_string())
        );
    }

    #[test]
    fn parse_linkinfo_reads_the_attributes() {
        let body = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"ffffffffffffffffffffffffffffffff\" lastworking=\"33333333333333333333333333333333\" error=\"patch bad.patch failed to apply\"/></directory>";
        let info = parse_linkinfo(body).unwrap().unwrap();
        assert_eq!(info.project.as_deref(), Some("test:factory"));
        assert_eq!(info.package.as_deref(), Some("test-pkgA"));
        assert_eq!(
            info.srcmd5.as_deref(),
            Some("dddddddddddddddddddddddddddddddd")
        );
        assert_eq!(
            info.baserev.as_deref(),
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
        );
        assert_eq!(
            info.xsrcmd5.as_deref(),
            Some("ffffffffffffffffffffffffffffffff")
        );
        assert_eq!(
            info.lastworking.as_deref(),
            Some("33333333333333333333333333333333")
        );
        assert_eq!(
            info.error.as_deref(),
            Some("patch bad.patch failed to apply")
        );
    }

    #[test]
    fn parse_linkinfo_rejects_non_hex_xsrcmd5() {
        // The md5 is a checksum, not free text: a non-hex value
        // is a malformed listing, never a value to carry.
        assert_eq!(
            parse_linkinfo("<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" xsrcmd5=\"aaa\"/></directory>").unwrap_err().kind(),
            ErrorKind::ServerError
        );
        assert_eq!(
            parse_linkinfo("<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" xsrcmd5=\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"/></directory>").unwrap_err().kind(),
            ErrorKind::ServerError
        );
    }

    #[test]
    fn parse_linkinfo_rejects_wrong_length_xsrcmd5() {
        // 31 and 33 hex digits: the length is part of the shape.
        assert!(
            parse_linkinfo("<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>").is_err()
        );
        assert!(
            parse_linkinfo("<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" xsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/></directory>").is_err()
        );
    }

    #[test]
    fn parse_linkinfo_accepts_32_hex_xsrcmd5() {
        // Lowercase and uppercase hex both read, carried verbatim.
        let info = parse_linkinfo(
            "<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" xsrcmd5=\"0123456789abcdef0123456789abcdef\"/></directory>",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            info.xsrcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        let info = parse_linkinfo(
            "<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" xsrcmd5=\"0123456789ABCDEF0123456789ABCDEF\"/></directory>",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            info.xsrcmd5.as_deref(),
            Some("0123456789ABCDEF0123456789ABCDEF")
        );
    }

    #[test]
    fn parse_linkinfo_rejects_escape_sequence_in_xsrcmd5() {
        // An escape sequence smuggled into the md5 is not 32
        // hex digits, so the listing is malformed.
        assert!(
            parse_linkinfo(
                "<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" xsrcmd5=\"\u{1b}[31maaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>",
            )
            .is_err()
        );
    }

    #[test]
    fn parse_linkinfo_rejects_non_hex_srcmd5_baserev_lastworking() {
        // The srcmd5, baserev and lastworking are md5s, not free
        // text: a non-hex value is a malformed listing, never a
        // value to carry.
        let base = "<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\"";
        assert_eq!(
            parse_linkinfo(&format!("{base} srcmd5=\"aaa\"/></directory>"))
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        assert!(parse_linkinfo(&format!("{base} baserev=\"aaa\"/></directory>")).is_err());
        assert!(parse_linkinfo(&format!("{base} lastworking=\"aaa\"/></directory>")).is_err());
        assert!(
            parse_linkinfo(&format!(
                "{base} srcmd5=\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"/></directory>"
            ))
            .is_err()
        );
    }

    #[test]
    fn parse_linkinfo_rejects_wrong_length_srcmd5_baserev_lastworking() {
        // 31 and 33 hex digits: the length is part of the shape.
        let base = "<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\"";
        for (field, value) in [
            ("srcmd5", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ("srcmd5", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            ("baserev", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ("lastworking", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ] {
            assert!(
                parse_linkinfo(&format!("{base} {field}=\"{value}\"/></directory>")).is_err(),
                "{field}={value} must be refused"
            );
        }
    }

    #[test]
    fn parse_linkinfo_accepts_32_hex_srcmd5_baserev_lastworking() {
        // Lowercase and uppercase hex both read, carried verbatim.
        let info = parse_linkinfo(
            "<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"0123456789abcdef0123456789abcdef\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" lastworking=\"33333333333333333333333333333333\"/></directory>",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            info.srcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            info.baserev.as_deref(),
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
        );
        assert_eq!(
            info.lastworking.as_deref(),
            Some("33333333333333333333333333333333")
        );
        let info = parse_linkinfo(
            "<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"0123456789ABCDEF0123456789ABCDEF\"/></directory>",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            info.srcmd5.as_deref(),
            Some("0123456789ABCDEF0123456789ABCDEF")
        );
    }

    #[test]
    fn parse_linkinfo_rejects_escape_sequence_in_srcmd5() {
        // An escape sequence smuggled into the md5 is not 32
        // hex digits, so the listing is malformed.
        assert!(
            parse_linkinfo(
                "<directory name=\"test:factory/test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&amp;\"/></directory>",
            )
            .is_err()
        );
    }

    #[test]
    fn parse_linkinfo_none_without_linkinfo() {
        let body = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"test-pkgA.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>";
        assert_eq!(parse_linkinfo(body).unwrap(), None);
        let body = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/>";
        assert_eq!(parse_linkinfo(body).unwrap(), None);
    }

    #[test]
    fn parse_linkinfo_malformed_body_is_error_not_none() {
        assert!(parse_linkinfo("garbage").is_err());
        assert!(parse_linkinfo("<directory name=\"x\">").is_err());
        assert!(parse_linkinfo("<collection/>").is_err());
    }

    #[test]
    fn parse_linkinfo_unescapes_the_error() {
        let body = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" error=\"patch &quot;bad.patch&quot; failed\"/></directory>";
        let info = parse_linkinfo(body).unwrap().unwrap();
        assert_eq!(info.error.as_deref(), Some("patch \"bad.patch\" failed"));
    }

    #[test]
    fn parse_linkinfo_reads_an_error_containing_an_angle_bracket() {
        // A `>` inside the error text is legal XML and must not end
        // the tag: truncating there drops the error, and a broken
        // link would read as unbroken.
        let body = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" error=\"patch failed: a > b\"/></directory>";
        let info = parse_linkinfo(body).unwrap().unwrap();
        assert_eq!(info.error.as_deref(), Some("patch failed: a > b"));
    }

    #[test]
    fn parse_linkinfo_reads_attrs_with_linked_children() {
        let body = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"patch failed\"><linked project=\"test:factory\" package=\"test-pkgB\"/></linkinfo></directory>";
        let info = parse_linkinfo(body).unwrap().unwrap();
        assert_eq!(
            info.srcmd5.as_deref(),
            Some("dddddddddddddddddddddddddddddddd")
        );
        assert_eq!(info.error.as_deref(), Some("patch failed"));
    }

    #[test]
    fn parse_linkinfo_accepts_an_xml_prolog() {
        // The server may emit an XML prolog before the <directory>
        // element; the result is the same as without one.
        let plain = "<directory name=\"test:factory/test-pkgA\"/>";
        let prolog = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{plain}");
        assert_eq!(
            parse_linkinfo(&prolog).unwrap(),
            parse_linkinfo(plain).unwrap()
        );
        // Bare prolog, and whitespace/newline between prolog and element.
        assert_eq!(
            parse_linkinfo(&format!("<?xml?>{plain}")).unwrap(),
            parse_linkinfo(plain).unwrap()
        );
        assert_eq!(
            parse_linkinfo(&format!("<?xml version=\"1.0\"?>\n{plain}")).unwrap(),
            parse_linkinfo(plain).unwrap()
        );
        // A prolog that never terminates is malformed, not a missing <directory>.
        assert!(parse_linkinfo("<?xml version=\"1.0\" <directory></directory>").is_err());
        assert!(parse_linkinfo("<?xml version=\"1.0\"").is_err());
        // `<?xmlfoo` is not a prolog at all: the guard rejects it as
        // malformed rather than skipping a prefix that is not one.
        assert!(parse_linkinfo("<?xmlfoo version=\"1.0\"?><directory></directory>").is_err());
    }

    #[test]
    fn parse_linkinfo_malformed_error_carries_response_preview() {
        // The failure stays fail-closed, but the error names what was
        // received, so the caller can diagnose it.
        let err = parse_linkinfo("garbage").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("garbage"), "{}", err.context);
        // A long body is capped: the preview carries the head, not the tail.
        let long = format!("<collection>{}</collection>", "x".repeat(3000));
        let err = parse_linkinfo(&long).unwrap_err();
        assert!(err.context.contains("... [truncated,"), "{}", err.context);
        assert!(!err.context.contains(&"x".repeat(3000)), "{}", err.context);
        // An empty body still fails closed, and says so.
        let err = parse_linkinfo("").unwrap_err();
        assert!(err.context.contains("<empty response>"), "{}", err.context);
    }

    #[test]
    fn parse_directory_rev_reads_rev_and_vrev() {
        let body = "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        assert_eq!(
            parse_directory_rev(body).unwrap(),
            (
                Some("42".to_string()),
                Some("1".to_string()),
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
        let body = "<directory name=\"srcpkg\" srcmd5=\"ffffffffffffffffffffffffffffffff\"/>";
        assert_eq!(
            parse_directory_rev(body).unwrap(),
            (
                None,
                None,
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
    }

    #[test]
    fn parse_directory_rev_reads_a_blank_srcmd5_as_absent() {
        // Blank means absent everywhere: parse_directory already reads
        // a blank srcmd5 as absent, and the revision-pinned read must
        // agree on the same body.
        let body = "<directory name=\"foo\" rev=\"7\" vrev=\"1\" srcmd5=\" \"></directory>";
        assert_eq!(
            parse_directory_rev(body).unwrap(),
            (Some("7".to_string()), Some("1".to_string()), None,)
        );
        assert_eq!(parse_directory(body).unwrap().srcmd5, None);
    }

    #[test]
    fn parse_directory_rev_rejects_non_hex_srcmd5() {
        // The srcmd5 pins the working-copy base: a non-hex value
        // is a malformed listing, never a base to record.
        assert_eq!(
            parse_directory_rev(
                "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"aaa\" vrev=\"1\"/>"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::ServerError
        );
        assert_eq!(
            parse_directory_rev("<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\" vrev=\"1\"/>").unwrap_err().kind(),
            ErrorKind::ServerError
        );
    }

    #[test]
    fn parse_directory_rev_rejects_wrong_length_srcmd5() {
        // 31 and 33 hex digits: the length is part of the shape.
        assert!(
            parse_directory_rev("<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\"/>").is_err()
        );
        assert!(
            parse_directory_rev("<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" vrev=\"1\"/>").is_err()
        );
    }

    #[test]
    fn parse_directory_rev_accepts_32_hex_srcmd5() {
        // Lowercase and uppercase hex both read, carried verbatim.
        assert_eq!(
            parse_directory_rev("<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"0123456789abcdef0123456789abcdef\" vrev=\"1\"/>").unwrap(),
            (
                Some("42".to_string()),
                Some("1".to_string()),
                Some("0123456789abcdef0123456789abcdef".to_string()),
            )
        );
        assert_eq!(
            parse_directory_rev("<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"0123456789ABCDEF0123456789ABCDEF\" vrev=\"1\"/>").unwrap(),
            (
                Some("42".to_string()),
                Some("1".to_string()),
                Some("0123456789ABCDEF0123456789ABCDEF".to_string()),
            )
        );
    }

    #[test]
    fn parse_directory_rev_rejects_escape_sequence_in_srcmd5() {
        // An escape sequence smuggled into the md5 is not 32
        // hex digits, so the listing is malformed.
        assert!(
            parse_directory_rev("<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&amp;\" vrev=\"1\"/>").is_err()
        );
    }

    #[test]
    fn parse_directory_rev_malformed_body_is_error() {
        assert!(parse_directory_rev("garbage").is_err());
        assert!(parse_directory_rev("<directory name=\"x\">").is_err());
        assert!(parse_directory_rev("<collection/>").is_err());
    }

    #[test]
    fn parse_directory_rev_rejects_space_before_self_closing_slash() {
        // The slash must directly precede `>`: `<directory .../ >`
        // is not self-closing, it is malformed — the server never
        // emits that form. The tight form still reads.
        assert!(parse_directory_rev(
            "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" / >"
        )
        .is_err());
        // The same malformed form with a closing tag is rejected too:
        // the slash is not an open tag, so there is no element to close.
        assert!(parse_directory_rev(
            "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" / ></directory>"
        )
        .is_err());
        assert_eq!(
            parse_directory_rev(
                "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" />"
            )
            .unwrap(),
            (
                Some("42".to_string()),
                None,
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
    }

    #[test]
    fn parse_directory_rev_accepts_an_xml_prolog() {
        // The server may emit an XML prolog before the directory
        // element; the result is the same as without one.
        let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        assert_eq!(
            parse_directory_rev(body).unwrap(),
            (
                Some("42".to_string()),
                Some("1".to_string()),
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
        // Bare prolog, and whitespace/newline between prolog and element.
        assert_eq!(
            parse_directory_rev(
                "<?xml?><directory name=\"srcpkg\" srcmd5=\"ffffffffffffffffffffffffffffffff\"/>"
            )
            .unwrap(),
            (
                None,
                None,
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
        assert_eq!(
            parse_directory_rev("<?xml version=\"1.0\"?>\n<directory name=\"srcpkg\" rev=\"7\"/>")
                .unwrap(),
            (Some("7".to_string()), None, None)
        );
        // A prolog that never terminates is malformed, not a missing directory.
        assert!(parse_directory_rev("<?xml version=\"1.0\" <directory></directory>").is_err());
        assert!(parse_directory_rev("<?xml version=\"1.0\"").is_err());
        // `<?xmlfoo` is not a prolog at all: the guard rejects it as
        // malformed rather than skipping a prefix that is not one.
        assert!(parse_directory_rev("<?xmlfoo version=\"1.0\"?><directory></directory>").is_err());
    }

    #[test]
    fn parse_directory_rev_malformed_error_carries_response_preview() {
        // The failure stays fail-closed, but the error names what was
        // received, so the caller can diagnose it.
        let err = parse_directory_rev("garbage").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("garbage"), "{}", err.context);
        // A long body is capped: the preview carries the head, not the tail.
        let long = format!("<collection>{}</collection>", "x".repeat(3000));
        let err = parse_directory_rev(&long).unwrap_err();
        assert!(err.context.contains("... [truncated,"), "{}", err.context);
        assert!(!err.context.contains(&"x".repeat(3000)), "{}", err.context);
        // An empty body still fails closed, and says so.
        let err = parse_directory_rev("").unwrap_err();
        assert!(err.context.contains("<empty response>"), "{}", err.context);
    }

    #[test]
    fn parse_package_names_reads_entry_names() {
        let body = "<directory name=\"test:factory\"><entry name=\"pkgA\"/><entry name=\"pkgB\"/><entry name=\"pkgC\"/></directory>";
        assert_eq!(
            parse_package_names(body).unwrap(),
            vec!["pkgA".to_string(), "pkgB".to_string(), "pkgC".to_string()]
        );
        let body = "<directory name=\"test:factory\"/>";
        assert_eq!(parse_package_names(body).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn parse_package_names_malformed_body_is_error() {
        assert!(parse_package_names("garbage").is_err());
        assert!(parse_package_names("<directory name=\"x\">").is_err());
        let body = "<directory name=\"test:factory\"><entry size=\"10\"/></directory>";
        assert!(parse_package_names(body).is_err());
    }

    #[test]
    fn parse_package_names_accepts_an_xml_prolog() {
        // The server may emit an XML prolog before the directory
        // element; the result is the same as without one.
        let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><directory name=\"test:factory\"><entry name=\"pkgA\"/><entry name=\"pkgB\"/></directory>";
        assert_eq!(
            parse_package_names(body).unwrap(),
            vec!["pkgA".to_string(), "pkgB".to_string()]
        );
        // Bare prolog, and whitespace/newline between prolog and element.
        assert_eq!(
            parse_package_names("<?xml?><directory name=\"test:factory\"/>").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_package_names(
                "<?xml version=\"1.0\"?>\n<directory name=\"test:factory\"><entry name=\"pkgA\"/></directory>"
            )
            .unwrap(),
            vec!["pkgA".to_string()]
        );
        // A prolog that never terminates is malformed, not an empty listing.
        assert!(parse_package_names("<?xml version=\"1.0\" <directory></directory>").is_err());
        assert!(parse_package_names("<?xml version=\"1.0\"").is_err());
        // `<?xmlfoo` is not a prolog at all: the guard rejects it as
        // malformed rather than skipping a prefix that is not one.
        assert!(parse_package_names("<?xmlfoo version=\"1.0\"?><directory></directory>").is_err());
    }

    #[test]
    fn parse_package_names_malformed_error_carries_response_preview() {
        // The failure stays fail-closed, but the error names what was
        // received, so the caller can diagnose it.
        let err = parse_package_names("garbage").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("garbage"), "{}", err.context);
        // A long body is capped: the preview carries the head, not the tail.
        let long = format!("<collection>{}</collection>", "x".repeat(3000));
        let err = parse_package_names(&long).unwrap_err();
        assert!(err.context.contains("... [truncated,"), "{}", err.context);
        assert!(!err.context.contains(&"x".repeat(3000)), "{}", err.context);
        // An empty body still fails closed, and says so.
        let err = parse_package_names("").unwrap_err();
        assert!(err.context.contains("<empty response>"), "{}", err.context);
    }

    #[test]
    fn delete_project_deletes_an_empty_project() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory",
                "<directory name=\"test:factory\"/>",
            )
            .with_delete(
                "https://api.opensuse.org/source/test:factory",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .delete_project(
                    "test:factory",
                    &DeleteProjectOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 1);
        let deletes = http.delete_calls();
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0].0, "https://api.opensuse.org/source/test:factory");
        assert!(deletes[0].1);
    }

    #[test]
    fn delete_project_refuses_a_non_empty_project_without_recursive() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/test:factory",
            "<directory name=\"test:factory\"><entry name=\"pkgA\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_project(
                "test:factory",
                &DeleteProjectOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The refusal happens before the delete: nothing is deleted.
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_project_recursive_deletes_without_the_package_check() {
        let http = FakeHttp::new().with_delete(
            "https://api.opensuse.org/source/test:factory?force=1&comment=cleanup",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = DeleteProjectOptions {
            recursive: true,
            force: true,
            comment: Some("cleanup".to_string()),
        };
        assert!(
            client
                .delete_project("test:factory", &options, &DryRun::new(false))
                .is_ok()
        );
        // Recursive skips the package list entirely: no GET.
        assert!(http.get_calls().is_empty());
        assert_eq!(http.delete_calls().len(), 1);
    }

    #[test]
    fn delete_project_non_ok_body_is_error_not_success() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory",
                "<directory name=\"test:factory\"/>",
            )
            .with_delete(
                "https://api.opensuse.org/source/test:factory",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_project(
                "test:factory",
                &DeleteProjectOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn delete_project_dry_run_records_plan_and_deletes_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .delete_project("test:factory", &DeleteProjectOptions::default(), &dry_run,)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: delete project test:factory (unverified: dry-run does not check the project is empty)".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_project_dry_run_names_recursive_and_force() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = DeleteProjectOptions {
            recursive: true,
            force: true,
            comment: None,
        };
        assert!(
            client
                .delete_project("test:factory", &options, &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: delete project test:factory with all its packages (force)"
                    .to_string()
            ]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_project_rejects_empty_comment_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = DeleteProjectOptions {
            comment: Some(String::new()),
            ..Default::default()
        };
        let err = client
            .delete_project("test:factory", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
        // The validation runs before the dry-run guard: a dry run
        // never promises a delete the server would refuse.
        let dry_run = DryRun::new(true);
        let err = client
            .delete_project("test:factory", &options, &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(dry_run.plan().is_empty());
    }

    #[test]
    fn delete_project_rejects_whitespace_only_comment_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_project(
                "test:factory",
                &DeleteProjectOptions {
                    comment: Some("   ".to_string()),
                    ..Default::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_project_rejects_overlong_comment_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_project(
                "test:factory",
                &DeleteProjectOptions {
                    comment: Some("x".repeat(2049)),
                    ..Default::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_project_rejects_control_characters_in_comment_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for comment in ["clean\nup", "clean\tup"] {
            let err = client
                .delete_project(
                    "test:factory",
                    &DeleteProjectOptions {
                        comment: Some(comment.to_string()),
                        ..Default::default()
                    },
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_project_accepts_a_2048_byte_comment_in_dry_run() {
        // The cap is 2048 bytes: a comment of exactly that length is
        // accepted, and the plan shows its first 80 characters.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .delete_project(
                    "test:factory",
                    &DeleteProjectOptions {
                        comment: Some("x".repeat(2048)),
                        ..Default::default()
                    },
                    &dry_run,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![format!(
                "[dry-run] would: delete project test:factory (comment {}…) (unverified: dry-run does not check the project is empty)",
                "x".repeat(80)
            )]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_project_dry_run_shows_the_comment_in_the_plan() {
        // The plan is one line: a comment longer than 80 characters
        // is cut there with an ellipsis, while a comment of exactly
        // 80 characters is shown whole — the same rule as the
        // delete-package message.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .delete_project(
                    "test:factory",
                    &DeleteProjectOptions {
                        comment: Some("x".repeat(100)),
                        ..Default::default()
                    },
                    &dry_run,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![format!(
                "[dry-run] would: delete project test:factory (comment {}…) (unverified: dry-run does not check the project is empty)",
                "x".repeat(80)
            )]
        );
        let dry_run = DryRun::new(true);
        assert!(
            client
                .delete_project(
                    "test:factory",
                    &DeleteProjectOptions {
                        comment: Some("x".repeat(80)),
                        ..Default::default()
                    },
                    &dry_run,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![format!(
                "[dry-run] would: delete project test:factory (comment {}) (unverified: dry-run does not check the project is empty)",
                "x".repeat(80)
            )]
        );
        // One character over the cap truncates: the boundary is
        // exactly 80, not 79 or 81.
        let dry_run = DryRun::new(true);
        assert!(
            client
                .delete_project(
                    "test:factory",
                    &DeleteProjectOptions {
                        comment: Some("x".repeat(81)),
                        ..Default::default()
                    },
                    &dry_run,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![format!(
                "[dry-run] would: delete project test:factory (comment {}…) (unverified: dry-run does not check the project is empty)",
                "x".repeat(80)
            )]
        );
        // The full option set reads in one line: recursive, force,
        // and the comment the delete would send — the `rdelete -r -f
        // -m 'cleanup'` shape, shown in the plan before anything is
        // deleted.
        let dry_run = DryRun::new(true);
        assert!(
            client
                .delete_project(
                    "test:factory",
                    &DeleteProjectOptions {
                        recursive: true,
                        force: true,
                        comment: Some("cleanup".to_string()),
                    },
                    &dry_run,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: delete project test:factory with all its packages (force, comment cleanup)"
                    .to_string()
            ]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_project_without_credentials_fails_closed() {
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
    fn delete_project_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .delete_project(
                    "test:factory/pkg",
                    &DeleteProjectOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn delete_file_deletes_the_file() {
        let http = FakeHttp::new().with_delete(
            "https://api.opensuse.org/source/test:factory/pkg/foo.spec?comment=removed%20foo.spec",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .delete_file(
                    "test:factory",
                    "pkg",
                    "foo.spec",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let deletes = http.delete_calls();
        assert_eq!(deletes.len(), 1);
        assert_eq!(
            deletes[0].0,
            "https://api.opensuse.org/source/test:factory/pkg/foo.spec?comment=removed%20foo.spec"
        );
        assert!(deletes[0].1);
    }

    #[test]
    fn delete_file_non_ok_body_is_error_not_success() {
        let http = FakeHttp::new().with_delete(
            "https://api.opensuse.org/source/test:factory/pkg/foo.spec?comment=removed%20foo.spec",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_file(
                "test:factory",
                "pkg",
                "foo.spec",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn delete_file_dry_run_records_plan_and_deletes_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .delete_file(
                    "test:factory",
                    "pkg",
                    "foo.spec",
                    &dry_run,
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: delete file test:factory/pkg/foo.spec (unverified: dry-run does not check the file exists)".to_string()]
        );
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_file_dry_run_with_bypass_names_the_bypass() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .delete_file(
                    "test:factory",
                    "pkg",
                    "foo.spec",
                    &dry_run,
                    DevelGuardBypass::Bypass
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: delete file test:factory/pkg/foo.spec (bypass-devel-guard) (unverified: dry-run does not check the file exists)"
                    .to_string()
            ]
        );
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn aggregate_option_suffix_names_the_bypass_when_set() {
        assert_eq!(
            aggregate_option_suffix(&AggregateOptions {
                force: DevelGuardBypass::Bypass,
                ..Default::default()
            }),
            " (bypass-devel-guard)"
        );
        assert_eq!(
            aggregate_option_suffix(&AggregateOptions::default()),
            String::new()
        );
    }

    #[test]
    fn delete_file_without_credentials_fails_closed() {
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
    fn delete_file_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .delete_file(
                    "test:factory/pkg",
                    "pkg",
                    "foo.spec",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(
            client
                .delete_file(
                    "test:factory",
                    "pkg",
                    "../foo.spec",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(
            client
                .delete_file(
                    "test:factory",
                    "pkg",
                    "",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(
            client
                .delete_file(
                    "test:factory",
                    "pkg",
                    ".",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(
            client
                .delete_file(
                    "test:factory",
                    "pkg",
                    "..",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_file_accepts_names_the_upload_rule_rejects() {
        // One-character names and dotfiles already on the server
        // delete: the upload rule does not apply to deletes.
        for filename in ["a", ".gitignore"] {
            let http = FakeHttp::new().with_delete(
                &format!(
                    "https://api.opensuse.org/source/test:factory/pkg/{filename}?comment=removed%20{filename}"
                ),
                "<status code=\"ok\"/>",
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert!(
                client
                    .delete_file(
                        "test:factory",
                        "pkg",
                        filename,
                        &DryRun::new(false),
                        DevelGuardBypass::Enforce
                    )
                    .is_ok()
            );
        }
    }

    #[test]
    fn delete_file_missing_file_is_not_found() {
        let http = FakeHttp::new().with_delete_error(
            "https://api.opensuse.org/source/test:factory/pkg/missing.spec?comment=removed%20missing.spec",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_file(
                "test:factory",
                "pkg",
                "missing.spec",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn undelete_package_posts_the_command_and_succeeds() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=undelete",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .undelete_package(
                    "test:factory",
                    "test-pkgA",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn undelete_package_non_ok_body_is_error_not_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=undelete",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .undelete_package(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn undelete_package_dry_run_records_plan_and_restores_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .undelete_package(
                    "test:factory",
                    "test-pkgA",
                    &dry_run,
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: restore deleted package test:factory/test-pkgA".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn undelete_package_without_credentials_fails_closed() {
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
    fn undelete_package_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .undelete_package(
                    "test:factory",
                    "test-pkgA/pkg",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn undelete_project_posts_the_command_and_succeeds() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=undelete",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .undelete_project("test:factory", &DryRun::new(false))
                .is_ok()
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn undelete_project_non_ok_body_is_error_not_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=undelete",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .undelete_project("test:factory", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn undelete_project_dry_run_records_plan_and_restores_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(client.undelete_project("test:factory", &dry_run).is_ok());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: restore deleted project test:factory".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn undelete_project_without_credentials_fails_closed() {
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
    fn undelete_project_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .undelete_project("test:factory/pkg", &DryRun::new(false))
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn aggregate_package_creates_from_source_meta() {
        let source_meta = "<package name=\"srcpkg\" project=\"srcprj\"><title>Source</title><description>Source package</description><devel project=\"srcdevel\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock><scmsync>https://example.com#main</scmsync></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/dstprj/srcpkg/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/dstprj/srcpkg/_aggregate",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/srcpkg/_meta",
                "<status code=\"ok\"/>",
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/srcpkg/_aggregate",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .aggregate_package(
                    "srcprj",
                    "srcpkg",
                    "dstprj",
                    "srcpkg",
                    &AggregateOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 2);
        // The target meta is built from the source meta: the devel,
        // person, lock, and scmsync entries are stripped, the project
        // and name are set.
        assert_eq!(
            puts[0].1,
            "<package name=\"srcpkg\" project=\"dstprj\"><title>Source</title><description>Source package</description></package>"
        );
        assert_eq!(
            puts[1].1,
            "<aggregatelist><aggregate project=\"srcprj\"><package>srcpkg</package></aggregate></aggregatelist>"
        );
    }

    #[test]
    fn aggregate_package_rename() {
        let source_meta = "<package name=\"srcpkg\" project=\"srcprj\"><title>Source</title><description>Source package</description></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/dstprj/dstpkg/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/dstprj/dstpkg/_aggregate",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/dstpkg/_meta",
                "<status code=\"ok\"/>",
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/dstpkg/_aggregate",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .aggregate_package(
                    "srcprj",
                    "srcpkg",
                    "dstprj",
                    "dstpkg",
                    &AggregateOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 2);
        assert_eq!(
            puts[0].1,
            "<package name=\"dstpkg\" project=\"dstprj\"><title>Source</title><description>Source package</description></package>"
        );
        assert_eq!(
            puts[1].1,
            "<aggregatelist><aggregate project=\"srcprj\"><package>srcpkg</package></aggregate></aggregatelist>"
        );
    }

    /// Helper run only as a subprocess by `aggregate_package_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn aggregate_package_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .aggregate_package(
                "test:factory",
                "test-pkgA",
                "devel:tools",
                "test-pkgA",
                &AggregateOptions {
                    repository_map: Vec::new(),
                    no_sources: false,
                    disable_publish: false,
                    force: DevelGuardBypass::Enforce,
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("aggregate-package"));
        // The guard's target lookup is the only request: the
        // plan note reads nothing, and the refusal runs before
        // any write.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn aggregate_package_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::remote::tests::aggregate_package_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn aggregate_package_same_source_and_target_is_refused() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .aggregate_package(
                "srcprj",
                "srcpkg",
                "srcprj",
                "srcpkg",
                &AggregateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn aggregate_package_refuses_an_existing_aggregate() {
        let source_meta = "<package name=\"srcpkg\" project=\"srcprj\"><title>Source</title><description>Source package</description></package>";
        let target_meta = "<package name=\"dstpkg\" project=\"dstprj\"><title>Target</title><description>Target package</description></package>";
        let aggregate = "<aggregatelist><aggregate project=\"srcprj\"><package>srcpkg</package></aggregate></aggregatelist>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/dstprj/dstpkg/_meta",
                target_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/dstprj/dstpkg/_aggregate",
                aggregate,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .aggregate_package(
                "srcprj",
                "srcpkg",
                "dstprj",
                "dstpkg",
                &AggregateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The refusal happens before anything is written.
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn aggregate_package_keeps_an_existing_target_meta() {
        let source_meta = "<package name=\"srcpkg\" project=\"srcprj\"><title>Source</title><description>Source package</description></package>";
        let target_meta = "<package name=\"dstpkg\" project=\"dstprj\"><title>Target</title><description>Target package</description></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/dstprj/dstpkg/_meta",
                target_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/dstprj/dstpkg/_aggregate",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/dstpkg/_aggregate",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .aggregate_package(
                    "srcprj",
                    "srcpkg",
                    "dstprj",
                    "dstpkg",
                    &AggregateOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        // Only the _aggregate is PUT: the existing meta is kept.
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<aggregatelist><aggregate project=\"srcprj\"><package>srcpkg</package></aggregate></aggregatelist>"
        );
    }

    #[test]
    fn aggregate_package_disable_publish_adds_publish_disable() {
        let source_meta = "<package name=\"srcpkg\" project=\"srcprj\"><title>Source</title><description>Source package</description></package>";
        let target_meta = "<package name=\"dstpkg\" project=\"dstprj\"><title>Target</title><description>Target package</description></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/dstprj/dstpkg/_meta",
                target_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/dstprj/dstpkg/_aggregate",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/dstpkg/_meta",
                "<status code=\"ok\"/>",
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/dstpkg/_aggregate",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = AggregateOptions {
            disable_publish: true,
            ..AggregateOptions::default()
        };
        assert!(
            client
                .aggregate_package(
                    "srcprj",
                    "srcpkg",
                    "dstprj",
                    "dstpkg",
                    &options,
                    &DryRun::new(false),
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 2);
        assert_eq!(
            puts[0].1,
            "<package name=\"dstpkg\" project=\"dstprj\"><title>Target</title><description>Target package</description><publish><disable/></publish></package>"
        );
    }

    #[test]
    fn aggregate_package_no_sources_and_repository_map_shape_the_document() {
        let source_meta = "<package name=\"srcpkg\" project=\"srcprj\"><title>Source</title><description>Source package</description></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/dstprj/srcpkg/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/dstprj/srcpkg/_aggregate",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/srcpkg/_meta",
                "<status code=\"ok\"/>",
            )
            .with_put(
                "https://api.opensuse.org/source/dstprj/srcpkg/_aggregate",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = AggregateOptions {
            repository_map: vec![
                ("standard".to_string(), "distro".to_string()),
                ("images".to_string(), "images".to_string()),
            ],
            no_sources: true,
            ..AggregateOptions::default()
        };
        assert!(
            client
                .aggregate_package(
                    "srcprj",
                    "srcpkg",
                    "dstprj",
                    "srcpkg",
                    &options,
                    &DryRun::new(false),
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 2);
        assert_eq!(
            puts[1].1,
            "<aggregatelist><aggregate project=\"srcprj\"><package>srcpkg</package><nosources/><repository target=\"distro\" source=\"standard\"/><repository target=\"images\" source=\"images\"/></aggregate></aggregatelist>"
        );
    }

    #[test]
    fn aggregate_package_dry_run_records_plan_and_aggregates_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = AggregateOptions {
            repository_map: vec![("standard".to_string(), "distro".to_string())],
            no_sources: true,
            ..AggregateOptions::default()
        };
        assert!(
            client
                .aggregate_package("srcprj", "srcpkg", "dstprj", "srcpkg", &options, &dry_run,)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: aggregate package srcprj/srcpkg into dstprj/srcpkg (no sources, 1 repository mapping) (unverified: dry-run does not read source/target meta; live refuses an existing _aggregate or a missing source)".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn aggregate_package_without_credentials_fails_closed() {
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
    fn aggregate_package_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .aggregate_package(
                    "srcprj",
                    "srcpkg",
                    "dstprj",
                    "dst/pkg",
                    &AggregateOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        let options = AggregateOptions {
            repository_map: vec![("bad/name".to_string(), "distro".to_string())],
            ..AggregateOptions::default()
        };
        assert!(
            client
                .aggregate_package(
                    "srcprj",
                    "srcpkg",
                    "dstprj",
                    "dstpkg",
                    &options,
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn release_package_posts_with_all_options_and_succeeds() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=release&repository=standard&arch=x86_64&target_project=test%3Arelease&target_repository=distro-1-ga&setrelease=1&nodelay=1",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = ReleaseOptions {
            repository: Some("standard".to_string()),
            architecture: Some("x86_64".to_string()),
            target_project: Some("test:release".to_string()),
            target_repository: Some("distro-1-ga".to_string()),
            set_release: Some("1".to_string()),
            no_delay: true,
        };
        assert!(
            client
                .release_package("test:factory", "test-pkgA", &options, &DryRun::new(false))
                .is_ok()
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn release_package_invoked_is_acceptance() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=release",
            "<status code=\"invoked\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .release_package(
                    "test:factory",
                    "test-pkgA",
                    &ReleaseOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
    }

    #[test]
    fn release_package_other_body_is_error_not_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=release",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .release_package(
                "test:factory",
                "test-pkgA",
                &ReleaseOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn release_package_target_project_needs_repository_and_target_repository() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let no_repository = ReleaseOptions {
            target_project: Some("test:release".to_string()),
            target_repository: Some("distro-1-ga".to_string()),
            ..ReleaseOptions::default()
        };
        assert!(
            client
                .release_package(
                    "test:factory",
                    "test-pkgA",
                    &no_repository,
                    &DryRun::new(false),
                )
                .is_err()
        );
        let no_target_repository = ReleaseOptions {
            repository: Some("standard".to_string()),
            target_project: Some("test:release".to_string()),
            ..ReleaseOptions::default()
        };
        assert!(
            client
                .release_package(
                    "test:factory",
                    "test-pkgA",
                    &no_target_repository,
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn release_package_target_repository_needs_a_target_project() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = ReleaseOptions {
            repository: Some("standard".to_string()),
            target_repository: Some("distro-1-ga".to_string()),
            ..ReleaseOptions::default()
        };
        assert!(
            client
                .release_package("test:factory", "test-pkgA", &options, &DryRun::new(false))
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn release_package_dry_run_records_plan_and_releases_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = ReleaseOptions {
            repository: Some("standard".to_string()),
            target_project: Some("test:release".to_string()),
            target_repository: Some("distro-1-ga".to_string()),
            no_delay: true,
            ..ReleaseOptions::default()
        };
        assert!(
            client
                .release_package("test:factory", "test-pkgA", &options, &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: release package test:factory/test-pkgA (repository standard, to test:release/distro-1-ga, no delay) (unverified: dry-run does not check the package exists)".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn release_package_without_credentials_fails_closed() {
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
    fn release_package_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .release_package(
                    "test:factory",
                    "test-pkgA/pkg",
                    &ReleaseOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_posts_scoped_rebuild_and_returns_id_and_secret() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild&project=test%3Afactory&package=test-pkgA&description=nightly%20rebuild",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">s3cr3t-token</data><data name=\"id\">1</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            project: Some("test:factory".to_string()),
            package: Some("test-pkgA".to_string()),
            description: Some("nightly rebuild".to_string()),
            scm_token: None,
        };
        let created = client.create_token(&options, &DryRun::new(false)).unwrap();
        assert_eq!(
            created,
            Some(CreatedToken {
                id: 1,
                token: "s3cr3t-token".to_string(),
                operation: TokenOperation::Rebuild,
                project: Some("test:factory".to_string()),
                package: Some("test-pkgA".to_string()),
                description: Some("nightly rebuild".to_string()),
            })
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn create_token_global_posts_without_scope() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=runservice",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">s3cr3t-token</data><data name=\"id\">7</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreateTokenOptions {
            operation: TokenOperation::Runservice,
            ..CreateTokenOptions::default()
        };
        let created = client.create_token(&options, &DryRun::new(false)).unwrap();
        assert_eq!(
            created,
            Some(CreatedToken {
                id: 7,
                token: "s3cr3t-token".to_string(),
                operation: TokenOperation::Runservice,
                project: None,
                package: None,
                description: None,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn create_token_workflow_with_scm_token_posts_it() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=workflow&scm_token=ghp_scm_pat",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">s3cr3t-token</data><data name=\"id\">9</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreateTokenOptions {
            operation: TokenOperation::Workflow,
            scm_token: Some("ghp_scm_pat".to_string()),
            ..CreateTokenOptions::default()
        };
        let created = client.create_token(&options, &DryRun::new(false)).unwrap();
        assert_eq!(
            created,
            Some(CreatedToken {
                id: 9,
                token: "s3cr3t-token".to_string(),
                operation: TokenOperation::Workflow,
                project: None,
                package: None,
                description: None,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn create_token_scm_token_refused_for_non_workflow() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Rebuild,
                    scm_token: Some("ghp_scm_pat".to_string()),
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_empty_scm_token_refused() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Workflow,
                    scm_token: Some(String::new()),
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_whitespace_only_scm_token_refused() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Workflow,
                    scm_token: Some("  \t ".to_string()),
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_scm_token_trimmed_before_post() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=workflow&scm_token=ghp_scm_pat",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">s3cr3t-token</data><data name=\"id\">9</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let created = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Workflow,
                    scm_token: Some("  ghp_scm_pat\t".to_string()),
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap();
        assert!(created.is_some());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn create_token_plan_names_scm_token_without_the_value() {
        let plan = create_token_plan(&CreateTokenOptions {
            operation: TokenOperation::Workflow,
            scm_token: Some("ghp_scm_pat".to_string()),
            ..CreateTokenOptions::default()
        });
        assert_eq!(plan, "create workflow token (with SCM token)");
        assert!(!plan.contains("ghp_scm_pat"));
    }

    #[test]
    fn create_token_other_body_is_error_not_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Rebuild,
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn create_token_response_without_id_is_error_not_partial_token() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">s3cr3t-token</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Rebuild,
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn create_token_response_without_token_is_error_not_partial_token() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"id\">1</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Rebuild,
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn create_token_response_with_non_numeric_id_is_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">s3cr3t-token</data><data name=\"id\">abc</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Rebuild,
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn create_token_response_with_empty_token_is_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\"></data><data name=\"id\">1</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Rebuild,
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn create_token_response_with_non_ok_status_is_error_despite_token_and_id() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild",
            "<status code=\"error\"><summary>Not Ok</summary><data name=\"token\">tok-fake-179</data><data name=\"id\">1</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Rebuild,
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn create_token_scope_needs_both_project_and_package() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let project_only = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            project: Some("test:factory".to_string()),
            ..CreateTokenOptions::default()
        };
        assert!(
            client
                .create_token(&project_only, &DryRun::new(false))
                .is_err()
        );
        let package_only = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            package: Some("test-pkgA".to_string()),
            ..CreateTokenOptions::default()
        };
        assert!(
            client
                .create_token(&package_only, &DryRun::new(false))
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_description_over_64_characters_is_refused() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            description: Some("x".repeat(65)),
            ..CreateTokenOptions::default()
        };
        let err = client
            .create_token(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_description_of_64_characters_is_accepted() {
        let description = "x".repeat(64);
        let url = format!(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild&description={description}"
        );
        let http = FakeHttp::new().with_post(
            &url,
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">tok-fake-179</data><data name=\"id\">1</data></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            description: Some(description),
            ..CreateTokenOptions::default()
        };
        let created = client.create_token(&options, &DryRun::new(false)).unwrap();
        assert!(created.is_some());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn create_token_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            project: Some("test:factory".to_string()),
            package: Some("test-pkgA/pkg".to_string()),
            ..CreateTokenOptions::default()
        };
        assert!(client.create_token(&options, &DryRun::new(false)).is_err());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_dry_run_records_plan_and_creates_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            project: Some("test:factory".to_string()),
            package: Some("test-pkgA".to_string()),
            description: Some("nightly rebuild".to_string()),
            scm_token: None,
        };
        assert_eq!(client.create_token(&options, &dry_run).unwrap(), None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create rebuild token for package test:factory/test-pkgA (description: nightly rebuild)".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_without_credentials_fails_closed() {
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
    fn create_token_with_api_key_fails_closed_without_username() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=rebuild",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"token\">s3cr3t-token</data><data name=\"id\">1</data></status>",
        );
        let client = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "api-key".to_string(),
            },
        )
        .unwrap();
        let err = client
            .create_token(
                &CreateTokenOptions {
                    operation: TokenOperation::Rebuild,
                    ..CreateTokenOptions::default()
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_token_dry_run_with_credentials_records_plan_without_posting() {
        let options = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            ..CreateTokenOptions::default()
        };
        // The client carries credentials: the dry-run guard
        // answers before the method's internal credentials check,
        // with no POST.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.create_token(&options, &DryRun::new(true)).unwrap(),
            None
        );
        assert!(http.post_calls().is_empty());
        // A Bearer token carries no username, but the client
        // carries the token: the dry-run guard answers before the
        // username check too.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "api-key".to_string(),
            },
        )
        .unwrap();
        assert_eq!(
            client.create_token(&options, &DryRun::new(true)).unwrap(),
            None
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn created_token_debug_redacts_the_secret() {
        let created = CreatedToken {
            id: 1,
            token: "tok-fake-179".to_string(),
            operation: TokenOperation::Rebuild,
            project: None,
            package: None,
            description: None,
        };
        let debug = format!("{created:?}");
        assert!(!debug.contains("tok-fake-179"));
        assert!(debug.contains("[redacted]"));
        assert!(debug.contains("CreatedToken"));
    }

    #[test]
    fn list_tokens_parses_the_live_shape() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/person/scarabeus_iv/token",
            "<directory count=\"2\">\n  <entry id=\"12795\" string=\"ybtQ9GiEPCyhqQbjaXpYzjzX\" kind=\"token\" description=\"\" enabled=\"true\" triggered_at=\"\"/>\n  <entry id=\"3\" string=\"s3cr3t\" kind=\"runservice\" description=\"nightly\" enabled=\"false\" triggered_at=\"2026-11-20T10:00:00Z\" project=\"home:scarabeus_iv\" package=\"geectl\"/>\n</directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let tokens = client.list_tokens().unwrap();
        assert_eq!(
            tokens,
            vec![
                TokenEntry {
                    id: 12795,
                    token: "ybtQ9GiEPCyhqQbjaXpYzjzX".to_string(),
                    kind: "token".to_string(),
                    description: None,
                    enabled: true,
                    triggered_at: None,
                    project: None,
                    package: None,
                },
                TokenEntry {
                    id: 3,
                    token: "s3cr3t".to_string(),
                    kind: "runservice".to_string(),
                    description: Some("nightly".to_string()),
                    enabled: false,
                    triggered_at: Some("2026-11-20T10:00:00Z".to_string()),
                    project: Some("home:scarabeus_iv".to_string()),
                    package: Some("geectl".to_string()),
                },
            ]
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn list_tokens_decodes_an_entity_encoded_description_once() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/person/scarabeus_iv/token",
            "<directory count=\"1\"><entry id=\"1\" string=\"s3cr3t\" kind=\"runservice\" description=\"a&amp;amp;b\" enabled=\"true\" triggered_at=\"\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let tokens = client.list_tokens().unwrap();
        assert_eq!(tokens.len(), 1);
        // The wire value decodes once to `a&amp;b`; a second decode
        // would corrupt it to `a&b`.
        assert_eq!(tokens[0].description, Some("a&amp;b".to_string()));
    }

    #[test]
    fn list_tokens_empty_directory_is_an_empty_list() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/person/scarabeus_iv/token",
            "<directory count=\"0\">\n</directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(client.list_tokens().unwrap(), Vec::new());
    }

    #[test]
    fn list_tokens_with_non_numeric_id_is_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/person/scarabeus_iv/token",
            "<directory count=\"1\"><entry id=\"nope\" string=\"s3cr3t\" kind=\"runservice\" description=\"\" enabled=\"true\" triggered_at=\"\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.list_tokens().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn list_tokens_with_other_enabled_is_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/person/scarabeus_iv/token",
            "<directory count=\"1\"><entry id=\"1\" string=\"s3cr3t\" kind=\"runservice\" description=\"\" enabled=\"yes\" triggered_at=\"\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.list_tokens().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn list_tokens_without_credentials_fails_closed() {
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
    fn delete_token_deletes_live_and_dry_run_deletes_nothing() {
        let http = FakeHttp::new().with_delete(
            "https://api.opensuse.org/person/scarabeus_iv/token/12795",
            "<status code=\"ok\"><summary>Ok</summary></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client.delete_token(12795, &DryRun::new(false)).unwrap();
        assert_eq!(http.delete_calls().len(), 1);
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client.delete_token(12795, &DryRun::new(true)).unwrap();
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_token_with_non_ok_status_is_error() {
        let http = FakeHttp::new().with_delete(
            "https://api.opensuse.org/person/scarabeus_iv/token/12795",
            "<status code=\"not_found\"><summary>Not found</summary></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.delete_token(12795, &DryRun::new(false)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn token_entry_debug_redacts_the_secret() {
        let entry = TokenEntry {
            id: 1,
            token: "tok-fake-179".to_string(),
            kind: "runservice".to_string(),
            description: None,
            enabled: true,
            triggered_at: None,
            project: None,
            package: None,
        };
        let debug = format!("{entry:?}");
        assert!(!debug.contains("tok-fake-179"));
        assert!(debug.contains("[redacted]"));
        assert!(debug.contains("TokenEntry"));
    }

    #[test]
    fn release_project_posts_the_command_and_succeeds() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=release&repository=standard&target_project=test%3Arelease&target_repository=distro-1-ga",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = ReleaseOptions {
            repository: Some("standard".to_string()),
            target_project: Some("test:release".to_string()),
            target_repository: Some("distro-1-ga".to_string()),
            ..ReleaseOptions::default()
        };
        assert!(
            client
                .release_project("test:factory", &options, &DryRun::new(false))
                .is_ok()
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn release_project_invoked_is_acceptance() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=release",
            "<status code=\"invoked\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .release_project(
                    "test:factory",
                    &ReleaseOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
    }

    #[test]
    fn release_project_dry_run_records_plan_and_releases_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .release_project("test:factory", &ReleaseOptions::default(), &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: release project test:factory (unverified: dry-run does not check the project exists)".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn release_project_without_credentials_fails_closed() {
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
    fn release_project_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .release_project(
                    "test:factory/pkg",
                    &ReleaseOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn lock_project_posts_lock_and_succeeds() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=lock",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .lock("test:factory", None, None, &DryRun::new(false))
                .is_ok()
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn lock_package_posts_set_flag_with_message() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=set_flag&flag=lock&status=enable&comment=freeze%20for%20release",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .lock(
                    "test:factory",
                    Some("test-pkgA"),
                    Some("freeze for release"),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn lock_project_with_message_posts_lock_with_comment() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=lock&comment=freeze%20for%20release",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .lock(
                    "test:factory",
                    None,
                    Some("freeze for release"),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn lock_project_empty_message_posts_lock_without_comment() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=lock",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .lock("test:factory", None, Some(""), &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn lock_project_whitespace_message_posts_lock_with_comment() {
        // A whitespace-only message is not empty, so it is sent:
        // only the empty message is dropped from the query.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=lock&comment=%20%20%20",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .lock("test:factory", None, Some("   "), &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn lock_package_empty_message_posts_set_flag_without_comment() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=set_flag&flag=lock&status=enable",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .lock(
                    "test:factory",
                    Some("test-pkgA"),
                    Some(""),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn lock_package_whitespace_message_posts_set_flag_with_comment() {
        // Sent, like osc sends it — the server does not record it
        // on a package lock, but the client does not drop it.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=set_flag&flag=lock&status=enable&comment=%20%20%20",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .lock(
                    "test:factory",
                    Some("test-pkgA"),
                    Some("   "),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn lock_other_body_is_error_not_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=lock",
            "<status code=\"error\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .lock("test:factory", None, None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn lock_dry_run_records_plan_and_locks_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .lock("test:factory", Some("test-pkgA"), None, &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: lock package test:factory/test-pkgA".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn lock_dry_run_plan_names_truncated_message() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        // A message longer than 80 characters is truncated, with an
        // ellipsis marking the cut — the plan is one line.
        let dry_run = DryRun::new(true);
        let long = "x".repeat(81);
        assert!(
            client
                .lock("test:factory", Some("test-pkgA"), Some(&long), &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![format!(
                "[dry-run] would: lock package test:factory/test-pkgA (message {}…)",
                "x".repeat(80)
            )]
        );
        // A message of exactly 80 characters is shown whole.
        let dry_run = DryRun::new(true);
        let exact = "x".repeat(80);
        assert!(
            client
                .lock("test:factory", None, Some(&exact), &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![format!(
                "[dry-run] would: lock project test:factory (message {})",
                "x".repeat(80)
            )]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn lock_without_credentials_fails_closed() {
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
    fn lock_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .lock("test:factory/pkg", None, None, &DryRun::new(false))
                .is_err()
        );
        assert!(
            client
                .lock(
                    "test:factory",
                    Some("test-pkgA/pkg"),
                    None,
                    &DryRun::new(false)
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn unlock_package_posts_unlock_with_message() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=unlock&comment=release%20done",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .unlock(
                    "test:factory",
                    Some("test-pkgA"),
                    "release done",
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn unlock_project_posts_unlock_with_message() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=unlock&comment=release%20done",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .unlock("test:factory", None, "release done", &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn unlock_other_body_is_error_not_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=unlock&comment=release%20done",
            "<status code=\"error\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .unlock("test:factory", None, "release done", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn unlock_dry_run_records_plan_and_unlocks_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .unlock("test:factory", None, "release done", &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: unlock project test:factory (message release done)".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn unlock_dry_run_plan_names_truncated_message() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        // A message longer than 80 characters is truncated, with an
        // ellipsis marking the cut — the plan is one line.
        let dry_run = DryRun::new(true);
        let long = "x".repeat(81);
        assert!(client.unlock("test:factory", None, &long, &dry_run).is_ok());
        assert_eq!(
            dry_run.plan(),
            vec![format!(
                "[dry-run] would: unlock project test:factory (message {}…)",
                "x".repeat(80)
            )]
        );
        // A message of exactly 80 characters is shown whole.
        let dry_run = DryRun::new(true);
        let exact = "x".repeat(80);
        assert!(
            client
                .unlock("test:factory", None, &exact, &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![format!(
                "[dry-run] would: unlock project test:factory (message {})",
                "x".repeat(80)
            )]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn unlock_without_credentials_fails_closed() {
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
    fn unlock_rejects_empty_message_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .unlock("test:factory", None, "", &DryRun::new(false))
                .is_err()
        );
        assert!(
            client
                .unlock("test:factory", None, "   ", &DryRun::new(false))
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn unlock_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .unlock(
                    "test:factory/pkg",
                    None,
                    "release done",
                    &DryRun::new(false)
                )
                .is_err()
        );
        assert!(
            client
                .unlock(
                    "test:factory",
                    Some("test-pkgA/pkg"),
                    "release done",
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_channels_project_posts_without_mode_and_succeeds() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=addchannels",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .add_channels(
                    "test:factory",
                    None,
                    &AddChannelsOptions::default(),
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
    fn add_channels_package_with_enable_all_posts_mode() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=addchannels&mode=enable_all",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = AddChannelsOptions {
            enable_all: true,
            ..AddChannelsOptions::default()
        };
        assert!(
            client
                .add_channels(
                    "test:factory",
                    Some("test-pkgA"),
                    &options,
                    &DryRun::new(false)
                )
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn add_channels_with_skip_disabled_posts_mode() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=addchannels&mode=skip_disabled",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = AddChannelsOptions {
            skip_disabled: true,
            ..AddChannelsOptions::default()
        };
        assert!(
            client
                .add_channels("test:factory", None, &options, &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn add_channels_other_body_is_error_not_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory?cmd=addchannels",
            "<status code=\"error\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .add_channels(
                "test:factory",
                None,
                &AddChannelsOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn add_channels_dry_run_records_plan_and_adds_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = AddChannelsOptions {
            enable_all: true,
            ..AddChannelsOptions::default()
        };
        assert!(
            client
                .add_channels("test:factory", None, &options, &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: add channels to project test:factory (enable all)".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_channels_without_credentials_fails_closed() {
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
    fn add_channels_exclusive_modes_are_refused_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = AddChannelsOptions {
            enable_all: true,
            skip_disabled: true,
        };
        assert!(
            client
                .add_channels("test:factory", None, &options, &DryRun::new(false))
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_channels_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .add_channels(
                    "test:factory/pkg",
                    None,
                    &AddChannelsOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(
            client
                .add_channels(
                    "test:factory",
                    Some("test-pkgA/pkg"),
                    &AddChannelsOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_containers_posts_and_succeeds() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=addcontainers",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .add_containers(
                    "test:factory",
                    "test-pkgA",
                    &AddContainersOptions::default(),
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
    fn add_containers_with_extend_package_names_posts_flag() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=addcontainers&extend_package_names=1",
            "<status code=\"ok\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = AddContainersOptions {
            extend_package_names: true,
        };
        assert!(
            client
                .add_containers("test:factory", "test-pkgA", &options, &DryRun::new(false))
                .is_ok()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn add_containers_other_body_is_error_not_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=addcontainers",
            "<status code=\"error\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .add_containers(
                "test:factory",
                "test-pkgA",
                &AddContainersOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn add_containers_dry_run_records_plan_and_adds_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = AddContainersOptions {
            extend_package_names: true,
        };
        assert!(
            client
                .add_containers("test:factory", "test-pkgA", &options, &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: add containers to package test:factory/test-pkgA (extend package names)"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_containers_without_credentials_fails_closed() {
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
    fn add_containers_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .add_containers(
                    "test:factory/pkg",
                    "test-pkgA",
                    &AddContainersOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(
            client
                .add_containers(
                    "test:factory",
                    "test-pkgA/pkg",
                    &AddContainersOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_creates_with_scmsync() {
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:Admin/_meta",
                project_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreatePackageOptions {
            scmsync: Some("https://mygitea1.com#main".to_string()),
            ..CreatePackageOptions::default()
        };
        assert!(
            client
                .create_package_with_options(
                    "home:Admin",
                    "test-GitPkgA",
                    "",
                    "",
                    &options,
                    &DryRun::new(false),
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<package name=\"test-GitPkgA\" project=\"home:Admin\"><title></title><description></description><scmsync>https://mygitea1.com#main</scmsync></package>"
        );
    }

    #[test]
    fn create_package_with_options_dry_run_plan_redacts_credentialed_scmsync() {
        // The dry-run plan line names the creation's scmsync URL:
        // a credentialed one must not ride into the plan (stderr
        // and the debug channel) verbatim.
        let dry_run = DryRun::new(true);
        let options = CreatePackageOptions {
            scmsync: Some("https://user:MARKER@github.com/openSUSE/foo#main".to_string()),
            ..CreatePackageOptions::default()
        };
        assert!(
            !ObsClient::create_package_with_options_plan(
                "home:alice",
                "foo",
                "title",
                "description",
                &options,
                &dry_run,
            )
            .unwrap()
        );
        let plan = dry_run.plan();
        assert_eq!(plan.len(), 1);
        assert!(
            !plan[0].contains("MARKER"),
            "plan line echoes the credential: {}",
            plan[0]
        );
        assert_eq!(
            plan[0],
            "[dry-run] would: create package home:alice/foo (scmsync https://github.com/openSUSE/foo#main) (title: title) (description: description)"
        );
    }

    #[test]
    fn create_package_with_options_creates_without_scmsync() {
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:Admin/_meta",
                project_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:Admin/test-pkgEmpty/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/home:Admin/test-pkgEmpty/_meta",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .create_package_with_options(
                    "home:Admin",
                    "test-pkgEmpty",
                    "",
                    "",
                    &CreatePackageOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<package name=\"test-pkgEmpty\" project=\"home:Admin\"><title></title><description></description></package>"
        );
    }

    #[test]
    fn create_package_with_options_refuses_an_existing_package() {
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        let package_meta = "<package name=\"test-GitPkgA\" project=\"home:Admin\"><title></title><description></description><scmsync>https://mygitea1.com#main</scmsync></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:Admin/_meta",
                project_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                package_meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreatePackageOptions {
            scmsync: Some("https://mygitea2.com#main".to_string()),
            ..CreatePackageOptions::default()
        };
        let err = client
            .create_package_with_options(
                "home:Admin",
                "test-GitPkgA",
                "",
                "",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The refusal happens before anything is written.
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_force_overwrites_an_existing_package() {
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:Admin/_meta",
                project_meta,
            )
            .with_put(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreatePackageOptions {
            scmsync: Some("https://mygitea2.com#main".to_string()),
            force: true,
        };
        assert!(
            client
                .create_package_with_options(
                    "home:Admin",
                    "test-GitPkgA",
                    "",
                    "",
                    &options,
                    &DryRun::new(false),
                )
                .is_ok()
        );
        // Force skips the existence check: the only GET is the
        // project meta.
        assert_eq!(http.get_calls().len(), 1);
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<package name=\"test-GitPkgA\" project=\"home:Admin\"><title></title><description></description><scmsync>https://mygitea2.com#main</scmsync></package>"
        );
    }

    #[test]
    fn create_package_with_options_refuses_a_git_managed_project() {
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description><scmsync>https://example.com#main</scmsync></project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:Admin/_meta",
            project_meta,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CreatePackageOptions {
            scmsync: Some("https://mygitea1.com#main".to_string()),
            force: true,
        };
        let err = client
            .create_package_with_options(
                "home:Admin",
                "test-GitPkgA",
                "",
                "",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The refusal happens before the package is even looked up.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_missing_project_propagates_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:Admin1/_meta",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for options in [
            CreatePackageOptions::default(),
            CreatePackageOptions {
                force: true,
                ..CreatePackageOptions::default()
            },
        ] {
            let err = client
                .create_package_with_options(
                    "home:Admin1",
                    "test-pkgEmpty",
                    "",
                    "",
                    &options,
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::NotFound);
        }
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_scmsync_without_fragment_is_refused() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for scmsync in ["https://mygitea1.com", "https://mygitea1.com#"] {
            let options = CreatePackageOptions {
                scmsync: Some(scmsync.to_string()),
                ..CreatePackageOptions::default()
            };
            let err = client
                .create_package_with_options(
                    "home:Admin",
                    "test-GitPkgB",
                    "",
                    "",
                    &options,
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        assert!(http.get_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_dry_run_records_plan_and_creates_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = CreatePackageOptions {
            scmsync: Some("https://mygitea1.com#main".to_string()),
            force: true,
        };
        assert!(
            client
                .create_package_with_options(
                    "home:Admin",
                    "test-GitPkgA",
                    "",
                    "",
                    &options,
                    &dry_run,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create package home:Admin/test-GitPkgA (scmsync https://mygitea1.com#main, force)".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_dry_run_defaults_record_plain_plan() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .create_package_with_options(
                    "home:Admin",
                    "test-pkgEmpty",
                    "",
                    "",
                    &CreatePackageOptions::default(),
                    &dry_run,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create package home:Admin/test-pkgEmpty".to_string()]
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_without_credentials_fails_closed() {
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
    fn create_package_with_options_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .create_package_with_options(
                    "home:Admin",
                    "",
                    "",
                    "",
                    &CreatePackageOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(
            client
                .create_package_with_options(
                    "home:Admin/pkg",
                    "test-pkgEmpty",
                    "",
                    "",
                    &CreatePackageOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_pre_request_failures_carry_no_mutation_signal() {
        // Invalid names and a git-managed project fail before the
        // PUT: nothing was created, so the error carries no
        // may-have-applied signal.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_package_with_options(
                "home:Admin",
                "",
                "",
                "",
                &CreatePackageOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(!err.may_have_applied());
        assert!(http.put_calls().is_empty());
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:Admin/_meta",
            "<project name=\"home:Admin\"><title>Home</title><description>Home project</description><scmsync><url>https://example.com/org/repo</url></scmsync></project>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_package_with_options(
                "home:Admin",
                "test-pkg",
                "",
                "",
                &CreatePackageOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(!err.may_have_applied());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn create_package_with_options_lost_put_response_carries_the_mutation_signal() {
        // The PUT fails at the transport: the create may have
        // applied while its response was lost, so the error carries
        // the may-have-applied signal.
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:Admin/_meta",
                project_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put_error_sequence(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                &[ErrorKind::ServerError],
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_package_with_options(
                "home:Admin",
                "test-GitPkgA",
                "",
                "",
                &CreatePackageOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(err.may_have_applied());
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn create_package_with_options_refused_put_carries_no_mutation_signal() {
        // The PUT reaches the server and the server answers with a
        // non-ok body: the create was refused, not applied, so no
        // signal.
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:Admin/_meta",
                project_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                "<status code=\"error\"><summary>refused</summary></status>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_package_with_options(
                "home:Admin",
                "test-GitPkgA",
                "",
                "",
                &CreatePackageOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(!err.may_have_applied());
    }

    #[test]
    fn create_package_with_options_definitive_put_refusal_carries_no_mutation_signal() {
        // The PUT reaches the server and the server refuses it
        // outright — an invalid-input refusal, a 403, a TLS
        // failure, a 3xx response — so nothing applied, and the
        // error carries no may-have-applied signal. A 3xx is the
        // server answering, not a lost response; only a ureq-level
        // redirect failure (too many redirects, a 307/308 with a
        // body) maps to a server error and carries the signal.
        // Each case made exactly one PUT call: the refusal came
        // from the PUT itself, not from a pre-request check.
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        for kind in [
            ErrorKind::InvalidInput,
            ErrorKind::AuthFailed,
            ErrorKind::TlsError,
            ErrorKind::Redirect,
        ] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/home:Admin/_meta",
                    project_meta,
                )
                .with_get_error(
                    "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                    ErrorKind::NotFound,
                )
                .with_put_error_sequence(
                    "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                    &[kind],
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .create_package_with_options(
                    "home:Admin",
                    "test-GitPkgA",
                    "",
                    "",
                    &CreatePackageOptions::default(),
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert!(!err.may_have_applied(), "{kind:?} must carry no signal");
            assert_eq!(http.put_calls().len(), 1);
        }
    }

    #[test]
    fn create_package_with_options_transport_put_failure_carries_the_mutation_signal() {
        // The PUT fails at the transport — a timeout, or a server
        // error after retries (including a redirect failure, which
        // the transport maps to a server error) — so the create may
        // have applied while its response was lost, and the error
        // carries the signal. Each case made exactly one PUT call.
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        for kind in [ErrorKind::Timeout, ErrorKind::ServerError] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/home:Admin/_meta",
                    project_meta,
                )
                .with_get_error(
                    "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                    ErrorKind::NotFound,
                )
                .with_put_error_sequence(
                    "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                    &[kind],
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .create_package_with_options(
                    "home:Admin",
                    "test-GitPkgA",
                    "",
                    "",
                    &CreatePackageOptions::default(),
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert!(err.may_have_applied(), "{kind:?} must carry the signal");
            assert_eq!(http.put_calls().len(), 1);
        }
    }

    #[test]
    fn create_package_with_options_pre_send_put_failure_carries_no_mutation_signal() {
        // The PUT fails before the request leaves — a network
        // error (DNS, connection refused, bad proxy URL) — so
        // nothing applied, and the error carries no
        // may-have-applied signal. The case made exactly one PUT
        // call: the failure came from the PUT itself, not from a
        // pre-request check.
        let project_meta = "<project name=\"home:Admin\"><title>Home</title><description>Home project</description></project>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:Admin/_meta",
                project_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put_error_sequence(
                "https://api.opensuse.org/source/home:Admin/test-GitPkgA/_meta",
                &[ErrorKind::NetworkError],
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_package_with_options(
                "home:Admin",
                "test-GitPkgA",
                "",
                "",
                &CreatePackageOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(!err.may_have_applied());
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn create_project_puts_meta_and_returns_ok() {
        let http = FakeHttp::new().with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .create_project(
                    "home:alice",
                    "Alice's branch",
                    "Live test branch",
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].0,
            "https://api.opensuse.org/source/home:alice/_meta"
        );
        assert_eq!(
            puts[0].1,
            "<project name=\"home:alice\"><title>Alice&apos;s branch</title><description>Live test branch</description></project>"
        );
        // The creation PUT carried the credentials.
        assert!(puts[0].2);
    }

    #[test]
    fn create_project_without_credentials_fails_closed() {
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
    fn create_project_rejects_invalid_name_without_http() {
        // An invalid name is rejected before any request: no canned
        // response exists, so reaching the HTTP client would error
        // differently (FakeHttp: "no canned response").
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .create_project(
                    "home/alice",
                    "Alice's branch",
                    "Live test branch",
                    &DryRun::new(false)
                )
                .is_err()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn create_project_non_ok_body_is_error_not_success() {
        // The server answered 2xx but not ok: a failed creation must
        // never read as success.
        let http = FakeHttp::new().with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"not_found\"><summary>no such project</summary></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_project(
                "home:alice",
                "Alice's branch",
                "Live test branch",
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn create_project_escapes_meta_text() {
        // Title and description go into the `_meta` XML, so markup in
        // them must be escaped, not interpolated raw.
        let http = FakeHttp::new().with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .create_project(
                    "home:alice",
                    "A <branch> & friends",
                    "x\"y",
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0]
                .1
                .contains("<title>A &lt;branch&gt; &amp; friends</title>"),
            "title must be escaped in the _meta XML; got {}",
            puts[0].1
        );
        assert!(
            puts[0].1.contains("<description>x&quot;y</description>"),
            "description must be escaped in the _meta XML; got {}",
            puts[0].1
        );
    }

    #[test]
    fn create_project_dry_run_records_plan_and_creates_nothing() {
        // A dry-run caller invoking create directly must not mutate
        // the server: the creation is recorded in the plan and no PUT
        // runs (no canned response exists, so a PUT would fail). The
        // client carries credentials: the guard answers before the
        // method's internal credentials check, like delete_package.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        assert!(
            client
                .create_project("home:alice", "Alice's branch", "Live test branch", &dry)
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: create project home:alice (title: Alice's branch) (description: Live test branch)"
            ]
        );
    }

    #[test]
    fn create_package_puts_meta_and_returns_ok() {
        let http = FakeHttp::new().with_put(
            "https://api.opensuse.org/source/home:alice/foo/_meta",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .create_package(
                    "home:alice",
                    "foo",
                    "Foo",
                    "Live test package",
                    &DryRun::new(false)
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].0,
            "https://api.opensuse.org/source/home:alice/foo/_meta"
        );
        assert_eq!(
            puts[0].1,
            "<package name=\"foo\" project=\"home:alice\"><title>Foo</title><description>Live test package</description></package>"
        );
        assert!(puts[0].2);
    }

    #[test]
    fn create_package_retries_not_found_then_succeeds() {
        // The server's API replies to the project creation before
        // its backend has the project registered, so the immediately
        // following package PUT can 404 on the just-created project
        // (live run 44876734097). The library retries a
        // not-found; the second PUT lands.
        let http = FakeHttp::new()
            .with_put_error_sequence(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &[ErrorKind::NotFound],
            )
            .with_put(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .create_package(
                    "home:alice",
                    "foo",
                    "Foo",
                    "Live test package",
                    &DryRun::new(false)
                )
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 2);
    }

    #[test]
    fn create_package_persistent_not_found_surfaces_after_the_budget() {
        // A genuinely missing project still fails loudly instead of
        // hanging: with a 400 ms budget the full 500 ms delay never
        // fits inside it, so no retry is admitted and the helper
        // returns the original not-found after one PUT — the old
        // code slept and started the second PUT past the deadline
        // after a delayed wake. The production budget is 30 s,
        // passed by create_package; the helper takes the budget so
        // this test does not have to wait it out.
        let http = FakeHttp::new().with_put_error_sequence(
            "https://api.opensuse.org/source/home:alice/foo/_meta",
            &[
                ErrorKind::NotFound,
                ErrorKind::NotFound,
                ErrorKind::NotFound,
            ],
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .put_with_registration_retry(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\" />",
                std::time::Duration::from_millis(400),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn create_package_registration_retry_keeps_retrying_while_registration_catches_up() {
        // A retry admitted inside the budget still runs: with a
        // 1000 ms budget the first not-found leaves room for the
        // full 500 ms delay, so the helper sleeps and the second
        // PUT succeeds once registration has caught up. The clock
        // sleeps exactly 500 ms, so the retry wakes strictly inside
        // the budget with no real time passing — a delayed runner
        // cannot miss the deadline the way the real clock could.
        let http = FakeHttp::new()
            .with_put_error_sequence(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &[ErrorKind::NotFound],
            )
            .with_put(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<status code=\"ok\" />",
            );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let body = client
            .put_with_registration_retry(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\" />",
                std::time::Duration::from_millis(1000),
            )
            .expect("the admitted retry succeeds");
        assert_eq!(body, "<status code=\"ok\" />");
        assert_eq!(http.put_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_millis(500));
    }

    #[test]
    fn create_package_registration_retry_waking_past_deadline_returns_original_error_without_reissue()
     {
        // An admitted 500 ms delay that wakes at or past the deadline
        // must keep the original not-found, send no second PUT, and
        // emit no probe line: the probe is emitted only after the
        // wake check passes. The controllable clock sleeps 500 ms
        // plus a 1 ms overshoot, so the admitted delay wakes exactly
        // at the 501 ms deadline — the shape the real clock reaches
        // only via OS sleep overshoot. No real time passes.
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new().with_put_error_sequence(
            "https://api.opensuse.org/source/home:alice/foo/_meta",
            &[
                ErrorKind::NotFound,
                ErrorKind::NotFound,
                ErrorKind::NotFound,
            ],
        );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(
            std::time::Duration::from_millis(1),
        ));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug)
            .with_retry_clock(clock.clone());
        let err = client
            .put_with_registration_retry(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\" />",
                std::time::Duration::from_millis(501),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(http.put_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_millis(500));
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn create_package_registration_retry_waking_before_deadline_reissues_then_refuses() {
        // The same admitted 500 ms delay with a clock that sleeps
        // exactly 500 ms wakes strictly inside the 501 ms budget, so
        // the retry emits the probe and re-issues — and the second
        // not-found then refuses, because only 1 ms of budget is
        // left. The pair pins both wake outcomes: past the deadline
        // the original error returns with no second PUT, before it
        // the retry re-issues once.
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new().with_put_error_sequence(
            "https://api.opensuse.org/source/home:alice/foo/_meta",
            &[
                ErrorKind::NotFound,
                ErrorKind::NotFound,
                ErrorKind::NotFound,
            ],
        );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug)
            .with_retry_clock(clock.clone());
        let err = client
            .put_with_registration_retry(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\" />",
                std::time::Duration::from_millis(501),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(http.put_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_millis(500));
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["retry: create_package registration probe 1/501ms: still not found".to_string()]
        );
    }
    #[test]
    fn create_package_registration_retry_unusable_retry_after_returns_without_reissue() {
        // A 404 whose Retry-After is present but unusable:
        // the registration wait must not re-PUT on the
        // 500 ms cadence sooner than the server asked.
        let http = FakeHttp::new().with_put_error_retry_after_signal(
            "https://api.opensuse.org/source/home:alice/foo/_meta",
            ErrorKind::NotFound,
            crate::error::RetryAfterSignal::Unusable,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .put_with_registration_retry(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\" />",
                std::time::Duration::from_secs(30),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn create_package_does_not_retry_other_errors() {
        // Only a not-found retries: a server error fails fast on
        // the first attempt instead of burning the budget.
        let http = FakeHttp::new()
            .with_put_error_sequence(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &[ErrorKind::ServerError],
            )
            .with_put(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .create_package(
                "home:alice",
                "foo",
                "Foo",
                "Live test package",
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn create_package_without_credentials_fails_closed() {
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
    fn create_package_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .create_package(
                    "home/alice",
                    "foo",
                    "Foo",
                    "Live test package",
                    &DryRun::new(false)
                )
                .is_err()
        );
        assert!(
            client
                .create_package(
                    "home:alice",
                    "foo/bar",
                    "Foo",
                    "Live test package",
                    &DryRun::new(false)
                )
                .is_err()
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn create_package_dry_run_records_plan_and_creates_nothing() {
        // As create_project: the creation is recorded in the plan and
        // no request runs.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        assert!(
            client
                .create_package("home:alice", "foo", "Foo", "Live test package", &dry)
                .is_ok()
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: create package home:alice/foo (title: Foo) (description: Live test package)"
            ]
        );
    }

    #[test]
    fn upload_file_puts_file_and_returns_revision() {
        let http = FakeHttp::new().with_put(
            "https://api.opensuse.org/source/home:alice/foo/foo.spec",
            "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" version=\"1\" time=\"123\" user=\"Admin\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .upload_file(
                    "home:alice",
                    "foo",
                    "foo.spec",
                    "Name: foo\n",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .unwrap(),
            Some(1)
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].0,
            "https://api.opensuse.org/source/home:alice/foo/foo.spec"
        );
        assert_eq!(puts[0].1, "Name: foo\n");
        // The upload PUT carried the credentials.
        assert!(puts[0].2);
    }

    #[test]
    fn put_file_staged_puts_with_rev_repository_and_accepts_the_staged_answer() {
        // test_commit.py test_simple: the staged PUT carries
        // ?rev=repository and the server answers <revision
        // rev="repository">.
        let http = FakeHttp::new().with_put(
            FOO_SPEC_PUT_URL,
            "<revision rev=\"repository\">\n  <srcmd5>empty</srcmd5>\n</revision>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .put_file_staged(
                    "home:alice",
                    "foo",
                    "foo.spec",
                    "Name: foo\n",
                    &DryRun::new(false)
                )
                .unwrap(),
            Some(())
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].0, FOO_SPEC_PUT_URL);
        assert_eq!(puts[0].1, "Name: foo\n");
        assert!(puts[0].2);
    }

    #[test]
    fn put_file_staged_refuses_a_numbered_revision_answer() {
        // A staged PUT that answers with a real revision created one:
        // the stage did not stage. That is a server error, never
        // success.
        let http = FakeHttp::new().with_put(
            FOO_SPEC_PUT_URL,
            "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .put_file_staged(
                "home:alice",
                "foo",
                "foo.spec",
                "Name: foo\n",
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn put_file_staged_bytes_stages_binary_content() {
        let http = FakeHttp::new().with_put_bytes(
            BLOB_TAR_GZ_PUT_URL,
            "<revision rev=\"repository\">\n  <srcmd5>empty</srcmd5>\n</revision>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .put_file_staged_bytes(
                    "home:alice",
                    "foo",
                    "blob.tar.gz",
                    &[0, 1, 2, 3],
                    &DryRun::new(false)
                )
                .unwrap(),
            Some(())
        );
        let puts = http.put_bytes_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].0, BLOB_TAR_GZ_PUT_URL);
        assert_eq!(puts[0].1, vec![0, 1, 2, 3]);
        assert!(puts[0].2);
    }

    #[test]
    fn put_file_staged_dry_run_plans_and_puts_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .put_file_staged(
                    "home:alice",
                    "foo",
                    "foo.spec",
                    "Name: foo\n",
                    &DryRun::new(true)
                )
                .unwrap(),
            None
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn commit_filelist_validate_pass_returns_the_missing_list() {
        // test_commit.py test_simple: the validate pass posts the
        // sorted file list with withvalidate=1 and the server
        // answers error="missing" with the files it lacks.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=scarabeus_iv&withvalidate=1",
            "<directory error=\"missing\" name=\"foo\">\n  <entry md5=\"382588b92f5976de693f44c4d6df27b7\" name=\"nochange\" />\n</directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.validate = true;
        let answer = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[
                    CommitFileEntry::new("foo", "0d62ceea6020d75154078a20d8c9f9ba"),
                    CommitFileEntry::new("nochange", "382588b92f5976de693f44c4d6df27b7"),
                ],
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(answer.missing, vec!["nochange".to_string()]);
        assert!(answer.hash_challenge.is_empty());
        assert_eq!(answer.rev, None);
        assert!(!answer.service_running);
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(
            posts[0].0,
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=scarabeus_iv&withvalidate=1"
        );
        // The body is the sorted file list: foo before nochange.
        assert_eq!(
            posts[0].1,
            "<directory><entry name=\"foo\" md5=\"0d62ceea6020d75154078a20d8c9f9ba\" /><entry name=\"nochange\" md5=\"382588b92f5976de693f44c4d6df27b7\" /></directory>"
        );
        assert!(posts[0].2);
    }

    #[test]
    fn commit_filelist_bearer_without_user_reports_the_missing_username() {
        // A Bearer token authenticates but names no user: the
        // missing input is the username, not the credential, so
        // the refusal is a ConfigError naming the override —
        // the file-list user, or a username/password pair.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .unwrap();
        let options = CommitFilelistOptions::new("");
        let err = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[CommitFileEntry::new(
                    "foo",
                    "0d62ceea6020d75154078a20d8c9f9ba",
                )],
                &options,
                &DryRun::new(false),
            )
            .expect_err("a Bearer commit without a user must refuse");
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.to_string().contains("username"), "{err}");
        assert!(err.to_string().contains("GEECTL_OBS_USERNAME"), "{err}");
        assert!(
            err.to_string().contains("unset the OBS API key first"),
            "{err}"
        );
        assert!(
            err.to_string().contains("GEECTL_OBS_PASSWORD_FILE"),
            "{err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn commit_filelist_without_any_credentials_reports_missing_credentials() {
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
    fn commit_filelist_explicit_user_without_credentials_reports_missing_credentials() {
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
    fn commit_filelist_bearer_with_explicit_user_posts() {
        // A Bearer token with an explicit file-list user authenticates
        // and records the commit as that user.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=alice",
            "<directory name=\"foo\" rev=\"2\" srcmd5=\"2df1eacfe03a3bec2112529e7f4dc39a\" vrev=\"2\" />",
        );
        let client = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "token".to_string(),
            },
        )
        .unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.user = Some("alice".to_string());
        let answer = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[CommitFileEntry::new(
                    "foo",
                    "0d62ceea6020d75154078a20d8c9f9ba",
                )],
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(answer.rev, Some(2));
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert!(posts[0].2, "the Bearer token must authenticate the POST");
    }

    #[test]
    fn commit_filelist_basic_with_explicit_user_posts_as_the_explicit_user() {
        // The explicit file-list user names the commit even when
        // the credentials carry a Basic username: the override
        // wins over the resolved credential username.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=alice",
            "<directory name=\"foo\" rev=\"2\" srcmd5=\"2df1eacfe03a3bec2112529e7f4dc39a\" vrev=\"2\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.user = Some("alice".to_string());
        let answer = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[CommitFileEntry::new(
                    "foo",
                    "0d62ceea6020d75154078a20d8c9f9ba",
                )],
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(answer.rev, Some(2));
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert!(posts[0].2, "the Basic pair must authenticate the POST");
    }

    #[test]
    fn commit_filelist_dry_run_with_explicit_user_plans_and_posts_nothing() {
        // The client carries credentials: the dry-run guard answers
        // before the method's internal credentials check, so an
        // explicit file-list user still plans and posts nothing in
        // dry-run.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.user = Some("alice".to_string());
        assert_eq!(
            client
                .commit_filelist(
                    "home:alice",
                    "foo",
                    &[CommitFileEntry::new(
                        "foo",
                        "0d62ceea6020d75154078a20d8c9f9ba",
                    )],
                    &options,
                    &DryRun::new(true)
                )
                .unwrap(),
            None
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn commit_filelist_sha256_challenge_names_the_files() {
        // test_commit.py test_added_missing2_sha256: the validate
        // answer carries hash="new" on the challenged entry.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=scarabeus_iv&withvalidate=1",
            "<directory error=\"missing\" name=\"foo\">\n  <entry md5=\"14758f1afd44c09b7992073ccf00b43d\" name=\"bar\" hash=\"new\"/>\n</directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.validate = true;
        let answer = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[CommitFileEntry::new(
                    "bar",
                    "14758f1afd44c09b7992073ccf00b43d",
                )],
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(answer.missing, vec!["bar".to_string()]);
        assert_eq!(answer.hash_challenge, vec!["bar".to_string()]);
    }

    #[test]
    fn commit_filelist_final_pass_returns_rev_srcmd5_and_service_state() {
        // test_commit.py test_simple: the final pass (no
        // withvalidate) answers the committed directory with the new
        // revision; a running service run is reported on it.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=scarabeus_iv",
            "<directory name=\"foo\" rev=\"2\" srcmd5=\"2df1eacfe03a3bec2112529e7f4dc39a\" vrev=\"2\">\n  <entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" />\n  <serviceinfo code=\"running\" />\n</directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let answer = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[CommitFileEntry::new(
                    "foo",
                    "0d62ceea6020d75154078a20d8c9f9ba",
                )],
                &CommitFilelistOptions::new(""),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(answer.rev, Some(2));
        assert_eq!(
            answer.srcmd5,
            Some("2df1eacfe03a3bec2112529e7f4dc39a".to_string())
        );
        assert!(answer.missing.is_empty());
        assert!(answer.service_running);
    }

    #[test]
    fn commit_filelist_keeplink_passes_the_flag() {
        // test_commit.py test_expand: a commit of an expanded linked
        // package passes keeplink=1.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=scarabeus_iv&keeplink=1",
            "<directory name=\"foo\" rev=\"2\" srcmd5=\"2df1eacfe03a3bec2112529e7f4dc39a\" vrev=\"2\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.keeplink = true;
        let answer = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[CommitFileEntry::new(
                    "foo",
                    "0d62ceea6020d75154078a20d8c9f9ba",
                )],
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(answer.rev, Some(2));
    }

    #[test]
    fn commit_filelist_unexpected_error_attribute_is_a_server_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=scarabeus_iv&withvalidate=1",
            "<directory error=\"other\" name=\"foo\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.validate = true;
        let err = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[CommitFileEntry::new(
                    "foo",
                    "0d62ceea6020d75154078a20d8c9f9ba",
                )],
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn commit_filelist_malformed_answer_is_a_server_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/home:alice/foo?cmd=commitfilelist&comment=&user=scarabeus_iv&withvalidate=1",
            "garbage",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.validate = true;
        let err = client
            .commit_filelist(
                "home:alice",
                "foo",
                &[CommitFileEntry::new(
                    "foo",
                    "0d62ceea6020d75154078a20d8c9f9ba",
                )],
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn commit_filelist_dry_run_plans_and_posts_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut options = CommitFilelistOptions::new("");
        options.validate = true;
        assert_eq!(
            client
                .commit_filelist(
                    "home:alice",
                    "foo",
                    &[CommitFileEntry::new(
                        "foo",
                        "0d62ceea6020d75154078a20d8c9f9ba",
                    )],
                    &options,
                    &DryRun::new(true)
                )
                .unwrap(),
            None
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn commit_filelist_without_credentials_fails_closed() {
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
    fn commitfilelist_response_with_a_multibyte_char_after_entry_does_not_panic() {
        // `<entryé` must not slice one byte into the two-byte `é`
        // and panic; the parser skips the whole character and
        // reads the well-formed entry that follows.
        let body = "<directory error=\"missing\" name=\"foo\"><entryé <entry name=\"bar.txt\" md5=\"d41d8cd98f00b204e9800998ecf8427e\" /></directory>";
        let answer = parse_commitfilelist_response(body).unwrap();
        assert_eq!(answer.missing, vec!["bar.txt".to_string()]);
        assert!(answer.rev.is_none());
    }

    #[test]
    fn commitfilelist_response_rejects_non_hex_srcmd5() {
        // The srcmd5 is the commit's new base: a non-hex value
        // is a malformed answer, never a base to record.
        assert_eq!(
            parse_commitfilelist_response(
                "<directory name=\"foo\" rev=\"2\" srcmd5=\"aaa\"></directory>"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::ServerError
        );
        assert_eq!(
            parse_commitfilelist_response("<directory name=\"foo\" rev=\"2\" srcmd5=\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"></directory>")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
    }

    #[test]
    fn commitfilelist_response_rejects_wrong_length_srcmd5() {
        // 31 and 33 hex digits: the length is part of the shape.
        assert!(
            parse_commitfilelist_response("<directory name=\"foo\" rev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"></directory>")
                .is_err()
        );
        assert!(
            parse_commitfilelist_response("<directory name=\"foo\" rev=\"2\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"></directory>")
                .is_err()
        );
    }

    #[test]
    fn commitfilelist_response_accepts_32_hex_srcmd5() {
        // Lowercase and uppercase hex both read, carried verbatim.
        let answer = parse_commitfilelist_response(
            "<directory name=\"foo\" rev=\"2\" srcmd5=\"0123456789abcdef0123456789abcdef\"></directory>",
        )
        .unwrap();
        assert_eq!(
            answer.srcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        let answer = parse_commitfilelist_response(
            "<directory name=\"foo\" rev=\"2\" srcmd5=\"0123456789ABCDEF0123456789ABCDEF\"></directory>",
        )
        .unwrap();
        assert_eq!(
            answer.srcmd5.as_deref(),
            Some("0123456789ABCDEF0123456789ABCDEF")
        );
    }

    #[test]
    fn commitfilelist_response_rejects_escape_sequence_in_srcmd5() {
        // An escape sequence smuggled into the md5 unescapes to a
        // value that is not 32 hex digits, so the answer is
        // malformed.
        assert!(
            parse_commitfilelist_response("<directory name=\"foo\" rev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&amp;\"></directory>")
                .is_err()
        );
    }

    #[test]
    fn directory_rev_reads_rev_vrev_and_srcmd5() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.directory_rev("home:alice", "foo").unwrap(),
            (
                Some("42".to_string()),
                Some("1".to_string()),
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
    }

    #[test]
    fn directory_rev_routed_reads_the_authenticated_listing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.directory_rev("home:alice", "foo").unwrap(),
            (
                Some("42".to_string()),
                Some("1".to_string()),
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
    }

    #[test]
    fn directory_rev_reads_the_authenticated_listing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.directory_rev("home:alice", "foo").unwrap(),
            (
                Some("42".to_string()),
                Some("1".to_string()),
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
    }

    #[test]
    fn directory_listing_rev_reads_a_pinned_revision() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo?rev=41",
            "<directory name=\"foo\" rev=\"41\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let (listing, rev) = client
            .directory_listing_rev("home:alice", "foo", Some(&RevisionSpec::Rev(41)))
            .unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "foo");
        assert_eq!(
            listing.srcmd5,
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string())
        );
        assert_eq!(
            rev,
            (
                Some("41".to_string()),
                Some("1".to_string()),
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string()),
            )
        );
    }

    #[test]
    fn directory_rev_with_expanded_reads_link_and_service_md5s() {
        // The revision read carries the expanded md5s too: the
        // link's xsrcmd5 and the service's xsrcmd5/lsrcmd5.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><linkinfo project=\"devel:example\" package=\"foo\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" /><serviceinfo code=\"succeeded\" xsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" lsrcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let (rev, expanded) = client
            .directory_rev_with_expanded("home:alice", "foo")
            .unwrap();
        assert_eq!(
            rev,
            (
                Some("43".to_string()),
                Some("2".to_string()),
                Some("cccccccccccccccccccccccccccccccc".to_string()),
            )
        );
        assert_eq!(
            expanded,
            vec![
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
            ]
        );
    }

    #[test]
    fn directory_rev_with_expanded_empty_without_link_or_service() {
        // A plain package carries no expanded md5s.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let (rev, expanded) = client
            .directory_rev_with_expanded("home:alice", "foo")
            .unwrap();
        assert_eq!(
            rev,
            (
                Some("42".to_string()),
                Some("1".to_string()),
                Some("ffffffffffffffffffffffffffffffff".to_string()),
            )
        );
        assert!(expanded.is_empty());
    }

    #[test]
    fn directory_listing_refuses_a_sha_and_zero() {
        // The shared listing leaf guards like its siblings: a SHA
        // or a zero revision never reaches the server as `?rev=`.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .directory_listing(
                "home:alice",
                "foo",
                Some(&RevisionSpec::Sha("a".repeat(40))),
                false,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client
            .directory_listing("home:alice", "foo", Some(&RevisionSpec::Rev(0)), false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn directory_listing_rev_refuses_a_sha_and_zero() {
        // The pinned-revision leaf guards like the shared listing
        // leaf: a SHA or a zero revision never reaches the server
        // as `?rev=`.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .directory_listing_rev(
                "home:alice",
                "foo",
                Some(&RevisionSpec::Sha("a".repeat(40))),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client
            .directory_listing_rev("home:alice", "foo", Some(&RevisionSpec::Rev(0)))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn directory_listing_expanded_reads_the_expanded_listing_and_rev() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo?expand=1",
            "<directory name=\"foo\" rev=\"7\" srcmd5=\"dddddddddddddddddddddddddddddddd\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /><linkinfo project=\"home:alice\" package=\"foo\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"dddddddddddddddddddddddddddddddd\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let (listing, rev) = client
            .directory_listing_expanded("home:alice", "foo")
            .unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "foo");
        assert_eq!(
            listing.srcmd5,
            Some("dddddddddddddddddddddddddddddddd".to_string())
        );
        assert_eq!(
            rev,
            (
                Some("7".to_string()),
                Some("1".to_string()),
                Some("dddddddddddddddddddddddddddddddd".to_string()),
            )
        );
        // The expand read carried the credentials.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                true
            )]
        );
    }

    #[test]
    fn directory_listing_expanded_routed_reads_the_authed_route_with_credentials() {
        // The routed expanded listing takes the authenticated route
        // when credentials are held: the same read the authed twin
        // serves, through the one route split.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo?expand=1",
            "<directory name=\"foo\" rev=\"7\" srcmd5=\"dddddddddddddddddddddddddddddddd\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let listing = client
            .directory_listing_expanded_rev("home:alice", "foo", None)
            .unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "foo");
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                true
            )]
        );
    }

    #[test]
    fn directory_listing_expanded_rev_reads_the_authenticated_route() {
        // The expanded listing reads authenticated, with the
        // client's credentials.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo?expand=1",
            "<directory name=\"foo\" rev=\"7\" srcmd5=\"dddddddddddddddddddddddddddddddd\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let listing = client
            .directory_listing_expanded_rev("openSUSE:Factory", "foo", None)
            .unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?expand=1".to_string(),
                true
            )]
        );
    }

    #[test]
    fn upload_file_without_credentials_fails_closed() {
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
    fn upload_file_rejects_invalid_names_and_filenames_without_http() {
        // An invalid name or filename is rejected before any request:
        // no canned responses exist, so reaching the HTTP client would
        // error differently (FakeHttp: "no canned response").
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let live = DryRun::new(false);
        assert!(
            client
                .upload_file(
                    "home/alice",
                    "foo",
                    "foo.spec",
                    "x",
                    &live,
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(
            client
                .upload_file(
                    "home:alice",
                    "foo/bar",
                    "foo.spec",
                    "x",
                    &live,
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        // The server's filename rule (^[^./][^/]+$): a slash anywhere,
        // a leading dot, and a one-character name are all invalid.
        for bad in ["foo/bar.spec", ".hidden", "x", "", "_meta", "_attribute"] {
            assert!(
                client
                    .upload_file(
                        "home:alice",
                        "foo",
                        bad,
                        "x",
                        &live,
                        DevelGuardBypass::Enforce
                    )
                    .is_err(),
                "filename {bad:?} must be rejected"
            );
        }
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn upload_file_non_revision_body_is_error_not_success() {
        // The upload response is a revision document, not a status:
        // a `<status code="ok"/>` body (the meta-PUT success shape)
        // must never read as a successful upload.
        let http = FakeHttp::new().with_put(
            "https://api.opensuse.org/source/home:alice/foo/foo.spec",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .upload_file(
                "home:alice",
                "foo",
                "foo.spec",
                "Name: foo\n",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn upload_file_dry_run_records_plan_and_uploads_nothing() {
        // As create_project: the upload is recorded in the plan and
        // no request runs.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        assert_eq!(
            client
                .upload_file(
                    "home:alice",
                    "foo",
                    "foo.spec",
                    "Name: foo\n",
                    &dry,
                    DevelGuardBypass::Enforce
                )
                .unwrap(),
            None
        );
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: upload file home:alice/foo/foo.spec (unverified: dry-run does not check the package exists)"
            ]
        );
    }

    #[test]
    fn upload_file_refuses_a_maintained_product_target_without_http() {
        // The refusal runs before any request, live and dry-run: no
        // canned responses exist, so reaching the HTTP client would
        // error differently.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let live = DryRun::new(false);
        let dry = DryRun::default();
        for project in ["openSUSE:Leap:15.6:Update", "openSUSE:Maintenance:1234"] {
            let err = client
                .upload_file(
                    project,
                    "foo",
                    "foo.spec",
                    "x",
                    &live,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
            let err = client
                .upload_file_bytes(
                    project,
                    "foo",
                    "foo.spec",
                    b"x",
                    &live,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
            let err = client
                .upload_file(
                    project,
                    "foo",
                    "foo.spec",
                    "x",
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
            let err = client
                .upload_file_bytes(
                    project,
                    "foo",
                    "foo.spec",
                    b"x",
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        }
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn upload_file_bytes_unchecked_refuses_an_invalid_filename_without_http() {
        // The unchecked path skips the guards, not the filename rule: a listing entry
        // such as `_meta` would PUT to /source/<project>/<package>/_meta and overwrite
        // the package meta, so the cheap local check runs here too — before the dry-run
        // plan, like the checked upload.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for filename in ["_meta", "a/b", "x", "_log"] {
            for dry in [DryRun::new(false), DryRun::default()] {
                let err = client
                    .upload_file_bytes_unchecked(
                        "home:alice",
                        "foo",
                        filename,
                        b"x",
                        &dry,
                        DevelGuardBypass::Enforce,
                    )
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput, "{filename}");
            }
        }
        assert!(http.put_calls().is_empty());
        // A valid name still plans in dry-run: the check refuses only invalid names.
        let dry = DryRun::default();
        assert_eq!(
            client
                .upload_file_bytes_unchecked(
                    "home:alice",
                    "foo",
                    "foo.spec",
                    b"x",
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            None
        );
    }

    #[test]
    fn parse_revision_reads_the_rev_attribute() {
        // The backend's revision document, full shape.
        assert_eq!(
            parse_revision(
                "<revision rev=\"3\" vrev=\"3\" srcmd5=\"abc\" version=\"1\" time=\"123\" user=\"Admin\" />"
            ),
            Some(3)
        );
        // `vrev` comes first: the `rev=` inside `vrev=` is not the
        // revision (it is preceded by `v`, not whitespace).
        assert_eq!(parse_revision("<revision vrev=\"3\" rev=\"7\" />"), Some(7));
        // Not a revision document: a status-ok body (the meta-PUT
        // success shape), a revision list, a zero revision, and a
        // `<revisions>` tag all read as none.
        assert_eq!(parse_revision("<status code=\"ok\" />"), None);
        assert_eq!(
            parse_revision("<revisionlist><revision rev=\"1\" /></revisionlist>"),
            None
        );
        assert_eq!(parse_revision("<revision rev=\"0\" />"), None);
        assert_eq!(parse_revision("<revisions rev=\"1\" />"), None);
        assert_eq!(parse_revision(""), None);
    }

    /// The devel-package search URL `delete_package` builds for
    /// `home:scarabeus_iv/foo`, written out in full: the test pins
    /// the exact URL the client sends.
    const DEVEL_SEARCH_URL: &str = "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20devel%2F%40package%3D%27foo%27";

    #[test]
    fn delete_package_deletes_when_no_open_requests() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .package_requests_search_url("home:scarabeus_iv", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(DEVEL_SEARCH_URL, "<collection matches=\"0\"></collection>")
            .with_delete(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        // The pre-check search ran first, then the devel search
        // and the index file it unions in, then the DELETE.
        assert_eq!(http.get_calls().len(), 3);
        let deleted = http.delete_calls();
        assert_eq!(deleted.len(), 1);
        assert_eq!(
            deleted[0].0,
            "https://api.opensuse.org/source/home:scarabeus_iv/foo"
        );
        assert!(deleted[0].1);
    }

    #[test]
    fn delete_link_deletes_the_link_file() {
        let http = FakeHttp::new().with_delete(
            "https://api.opensuse.org/source/test:factory/test-pkgA/_link?comment=removed%20_link",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            obs.delete_link(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
        let deleted = http.delete_calls();
        assert_eq!(deleted.len(), 1);
        assert_eq!(
            deleted[0].0,
            "https://api.opensuse.org/source/test:factory/test-pkgA/_link?comment=removed%20_link"
        );
        assert!(deleted[0].1);
    }

    /// Helper run only as a subprocess by `delete_link_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn delete_link_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_link(
                "devel:tools",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("delete-link"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.delete_calls().is_empty());
    }
    #[test]
    fn delete_link_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::remote::tests::delete_link_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn delete_link_dry_run_records_the_delete_and_sends_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        assert!(
            obs.delete_link("test:factory", "test-pkgA", &dry, DevelGuardBypass::Enforce)
                .is_ok()
        );
        assert!(http.delete_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: delete link of test:factory/test-pkgA (unverified: dry-run does not check the link exists)".to_string()]
        );
    }

    #[test]
    fn delete_link_rejects_invalid_names_and_missing_credentials_without_http() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_link(
                "bad/project",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
        use crate::auth::Credentials;
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_refuses_when_open_requests_exist() {
        // A live request involves the package: the delete is refused
        // and no DELETE is made, so the request is not silently
        // revoked/declined by the API.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .package_requests_search_url("home:scarabeus_iv", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1398492\" /></collection>",
            )
            .with_delete(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The error names the blocking request.
        assert!(err.context.contains("1398492"));
        assert!(http.delete_calls().is_empty());
    }

    /// Helper run only as a subprocess by `delete_package_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn delete_package_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_package(
                "devel:tools",
                "test-pkgA",
                &DeletePackageOptions {
                    force: false,
                    message: None,
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("delete-package"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.delete_calls().is_empty());
    }
    #[test]
    fn delete_package_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::remote::tests::delete_package_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `delete_package_force_without_bypass_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn delete_package_force_without_bypass_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // `force` skips the open-requests precheck and is forwarded
        // as `force=1`, but it is not the guard bypass: with the
        // guard on and the bypass enforced, the delete is refused
        // before any of that runs.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
            "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .delete_package(
                "devel:tools",
                "test-pkgA",
                &DeletePackageOptions {
                    force: true,
                    message: None,
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("delete-package"));
        // The refusal names the bypass flag for this operation:
        // --force no longer bypasses the guard on delete-package.
        assert!(err.to_string().contains("--bypass-devel-guard"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.delete_calls().is_empty());
    }
    #[test]
    fn delete_package_force_without_bypass_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::remote::tests::delete_package_force_without_bypass_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn delete_package_bypass_without_force_deletes_without_force() {
        // The bypass is separate from `force`: with the bypass set
        // and `force` off, the guard is skipped, the open-requests
        // precheck still runs, and the DELETE carries no `force=1`.
        let dependents_url = "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Atools%27%20and%20devel%2F%40package%3D%27test-pkgA%27";
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .package_requests_search_url("devel:tools", "test-pkgA")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(dependents_url, "<collection matches=\"0\"></collection>")
            .with_delete(
                "https://api.opensuse.org/source/devel:tools/test-pkgA",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            obs.delete_package(
                "devel:tools",
                "test-pkgA",
                &DeletePackageOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Bypass,
            )
            .is_ok()
        );
        // The open-requests search and the dependents search are
        // the only reads besides the index file the dependents
        // search unions in: the bypassed guard never looks the
        // target up, and the DELETE carries no `force=1`.
        assert_eq!(
            http.get_calls(),
            vec![
                (search_url, true),
                (dependents_url.to_string(), true),
                (
                    crate::obs::devel_packages::DEVEL_PACKAGES_URL.to_string(),
                    true
                ),
            ]
        );
        assert_eq!(http.delete_calls().len(), 1);
        assert_eq!(
            http.delete_calls()[0].0,
            "https://api.opensuse.org/source/devel:tools/test-pkgA"
        );
    }

    /// Helper run only as a subprocess by
    /// `delete_package_bypass_skips_enabled_guard`: the guard reads
    /// its opt-in from the process environment, which cannot be set
    /// in-process without changing what other tests in the shared
    /// process read. Run directly it does nothing.
    #[test]
    fn delete_package_bypass_skips_enabled_guard_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The guard is on, but the bypass skips it: the delete
        // proceeds past the guard without looking the target up,
        // the open-requests precheck still runs, and the DELETE
        // carries no `force=1`. A guard-off bypass test cannot
        // prove this — with the guard off, Enforce deletes too.
        let dependents_url = "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Atools%27%20and%20devel%2F%40package%3D%27test-pkgA%27";
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .package_requests_search_url("devel:tools", "test-pkgA")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(dependents_url, "<collection matches=\"0\"></collection>")
            .with_delete(
                "https://api.opensuse.org/source/devel:tools/test-pkgA",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            obs.delete_package(
                "devel:tools",
                "test-pkgA",
                &DeletePackageOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Bypass,
            )
            .is_ok()
        );
        // The open-requests search and the dependents search are
        // the only reads besides the index file the dependents
        // search unions in: the bypassed guard never looks the
        // target up, and the DELETE carries no `force=1`.
        assert_eq!(
            http.get_calls(),
            vec![
                (search_url, true),
                (dependents_url.to_string(), true),
                (
                    crate::obs::devel_packages::DEVEL_PACKAGES_URL.to_string(),
                    true
                ),
            ]
        );
        assert_eq!(http.delete_calls().len(), 1);
        assert_eq!(
            http.delete_calls()[0].0,
            "https://api.opensuse.org/source/devel:tools/test-pkgA"
        );
    }
    #[test]
    fn delete_package_bypass_skips_enabled_guard() {
        run_test_in_subprocess(
            "obs::remote::tests::delete_package_bypass_skips_enabled_guard_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn delete_package_refuses_when_target_is_a_devel_package() {
        // The package is the devel package of openSUSE:Factory/foo:
        // the delete is refused and no DELETE is made, so the
        // dependent's leaf is not broken.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .package_requests_search_url("home:scarabeus_iv", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "zzz-unrelated devel:zzz-unrelated\n")
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(DEVEL_SEARCH_URL, "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package></collection>")
            .with_delete(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The error names the dependent and the way out.
        assert!(err.context.contains("openSUSE:Factory/foo"));
        assert!(err.context.contains("change_devel"));
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_refuses_a_devel_package_even_with_force() {
        // Force skips the open-requests search (no canned GET for
        // it exists, so a search would fail) but not the devel
        // guard: the delete is still refused.
        let http = FakeHttp::new().with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "zzz-unrelated devel:zzz-unrelated\n").with_get(DEVEL_SEARCH_URL, "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: true,
                    ..Default::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("openSUSE:Factory/foo"));
        assert!(err.context.contains("change_devel"));
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_refuses_a_devel_package_listed_only_in_the_git_index() {
        // The dependent lives only in the Factory git index: its
        // meta carries no `<devel>`, so the OBS search finds
        // nothing — but the delete is still refused, naming the
        // Factory dependent, and no DELETE is made.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27%20and%20devel%2F%40package%3D%27hwdata%27",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "hwdata devel:openSUSE:Factory\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_package(
                "devel:openSUSE:Factory",
                "hwdata",
                &DeletePackageOptions {
                    force: true,
                    ..Default::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("openSUSE:Factory/hwdata"));
        assert!(err.context.contains("change_devel"));
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_force_bypasses_precheck_and_forwards_force() {
        // Force skips the open-requests search entirely (no canned
        // GET for it exists, so a search would fail) but still runs
        // the devel search, and forwards force=1 to the API.
        let http = FakeHttp::new()
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_get(DEVEL_SEARCH_URL, "<collection matches=\"0\"></collection>")
            .with_delete(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo?force=1",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: true,
                    ..Default::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        // The GETs are the devel search and the index file it
        // unions in.
        assert_eq!(
            http.get_calls(),
            vec![
                (DEVEL_SEARCH_URL.to_string(), true),
                (
                    crate::obs::devel_packages::DEVEL_PACKAGES_URL.to_string(),
                    true
                ),
            ]
        );
        assert_eq!(http.delete_calls().len(), 1);
        assert_eq!(
            http.delete_calls()[0].0,
            "https://api.opensuse.org/source/home:scarabeus_iv/foo?force=1"
        );
    }

    #[test]
    fn delete_package_forwards_message_as_comment() {
        // The message is the server's `comment` parameter, like
        // osc's `-m` — and it rides alongside force when both
        // are set.
        let http = FakeHttp::new()
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_get(DEVEL_SEARCH_URL, "<collection matches=\"0\"></collection>")
            .with_delete(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo?force=1&comment=cleanup",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = DeletePackageOptions {
            force: true,
            message: Some("cleanup".to_string()),
        };
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        assert_eq!(
            http.delete_calls()[0].0,
            "https://api.opensuse.org/source/home:scarabeus_iv/foo?force=1&comment=cleanup"
        );
    }

    #[test]
    fn delete_package_encodes_message_query_characters() {
        // `&`, `=`, `+`, and a space in the message must reach the
        // server as one `comment` value, not as extra query pairs:
        // the query encoder percent-encodes them all.
        let http = FakeHttp::new()
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "zzz-unrelated devel:zzz-unrelated\n")
            .with_get(DEVEL_SEARCH_URL, "<collection matches=\"0\"></collection>")
            .with_delete(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo?force=1&comment=a%26b%3Dc%2Bd%20e",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = DeletePackageOptions {
            force: true,
            message: Some("a&b=c+d e".to_string()),
        };
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        assert_eq!(
            http.delete_calls()[0].0,
            "https://api.opensuse.org/source/home:scarabeus_iv/foo?force=1&comment=a%26b%3Dc%2Bd%20e"
        );
    }

    #[test]
    fn delete_package_rejects_empty_message_without_http() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: false,
                    message: Some(String::new()),
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_rejects_whitespace_only_message_without_http() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: false,
                    message: Some("   ".to_string()),
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_rejects_overlong_message_without_http() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: false,
                    message: Some("x".repeat(2049)),
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_accepts_a_2048_byte_message_in_dry_run() {
        // The cap is 2048 bytes: a message of exactly that length is
        // accepted, and the plan shows its first 80 characters.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: false,
                    message: Some("x".repeat(2048)),
                },
                &dry,
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        assert_eq!(
            dry.plan(),
            vec![format!(
                "[dry-run] would: delete package home:scarabeus_iv/foo (message {}…) (unverified: dry-run does not check for open requests or a devel-package use)",
                "x".repeat(80)
            )]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_rejects_control_characters_in_message_without_http() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for message in ["clean\nup", "clean\tup"] {
            let err = obs
                .delete_package(
                    "home:scarabeus_iv",
                    "foo",
                    &DeletePackageOptions {
                        force: false,
                        message: Some(message.to_string()),
                    },
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_dry_run_truncates_a_long_message_in_the_plan() {
        // The plan is one line: a message longer than 80 characters
        // is cut there with an ellipsis, while a message of exactly
        // 80 characters is shown whole.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: false,
                    message: Some("x".repeat(100)),
                },
                &dry,
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        assert_eq!(
            dry.plan(),
            vec![format!(
                "[dry-run] would: delete package home:scarabeus_iv/foo (message {}…) (unverified: dry-run does not check for open requests or a devel-package use)",
                "x".repeat(80)
            )]
        );
        let dry = DryRun::default();
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: false,
                    message: Some("x".repeat(80)),
                },
                &dry,
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        assert_eq!(
            dry.plan(),
            vec![format!(
                "[dry-run] would: delete package home:scarabeus_iv/foo (message {}) (unverified: dry-run does not check for open requests or a devel-package use)",
                "x".repeat(80)
            )]
        );
        // One character over the cap truncates: the boundary is
        // exactly 80, not 79 or 81.
        let dry = DryRun::default();
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: false,
                    message: Some("x".repeat(81)),
                },
                &dry,
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        assert_eq!(
            dry.plan(),
            vec![format!(
                "[dry-run] would: delete package home:scarabeus_iv/foo (message {}…) (unverified: dry-run does not check for open requests or a devel-package use)",
                "x".repeat(80)
            )]
        );
    }

    #[test]
    fn delete_package_without_credentials_fails_closed() {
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
    fn delete_package_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .delete_package(
                    "home:scarabeus_iv",
                    "foo/bar",
                    &DeletePackageOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(
            client
                .delete_package(
                    "",
                    "foo",
                    &DeletePackageOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn delete_package_non_ok_body_is_error_not_success() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .package_requests_search_url("home:scarabeus_iv", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(DEVEL_SEARCH_URL, "<collection matches=\"0\"></collection>")
            .with_delete(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<status code=\"not_found\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn delete_package_dry_run_records_plan_and_deletes_nothing() {
        // A dry-run caller invoking delete directly must not mutate
        // the server: the delete is recorded in the plan, and neither
        // the pre-check search nor the DELETE runs (no canned
        // responses exist, so either would fail). The options carry
        // a force flag and a message; the plan names both, and
        // the assertion below pins that shape.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        assert!(
            obs.delete_package(
                "home:scarabeus_iv",
                "foo",
                &DeletePackageOptions {
                    force: true,
                    message: Some("cleanup".to_string()),
                },
                &dry,
                DevelGuardBypass::Enforce
            )
            .is_ok()
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: delete package home:scarabeus_iv/foo (force, message cleanup) (unverified: dry-run does not check for open requests or a devel-package use)"
            ]
        );
    }

    const DIRECTORY_FIXTURE: &str = "<directory name=\"foo\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\">\
        <entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/>\
        <entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"567\" mtime=\"1700000001\"/>\
        <entry name=\"_link\"/>\
        <linkinfo project=\"home:Admin\" package=\"foo\"/>\
        <devel project=\"devel:languages:python\" package=\"foo\"/>\
        </directory>";

    #[test]
    fn directory_listing_parses_entries_and_linkinfo() {
        let listing = parse_directory(DIRECTORY_FIXTURE).unwrap();
        assert_eq!(
            listing.entries,
            vec![
                SourceFile {
                    name: "foo.spec".to_string(),
                    size: Some(1234),
                    mtime: Some(1_700_000_000),
                    md5: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                },
                SourceFile {
                    name: "foo.changes".to_string(),
                    size: Some(567),
                    mtime: Some(1_700_000_001),
                    md5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
                },
                SourceFile {
                    name: "_link".to_string(),
                    size: None,
                    mtime: None,
                    md5: None,
                },
            ]
        );
        assert_eq!(
            listing.linkinfo,
            Some(("home:Admin".to_string(), "foo".to_string()))
        );
        // The fixture carries a srcmd5 on the opening tag: the
        // listing pins the revision its entries belong to.
        assert_eq!(
            listing.srcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        // A listing without one reads as None, not an error.
        let listing = parse_directory("<directory name=\"foo\"></directory>").unwrap();
        assert_eq!(listing.srcmd5, None);
        // A self-closing listing carries the srcmd5 too: it is read
        // off the opening tag before the self-closing early return.
        let listing = parse_directory(
            "<directory name=\"foo\" srcmd5=\"0123456789abcdef0123456789abcdef\"/>",
        )
        .unwrap();
        assert_eq!(
            listing.srcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert!(listing.entries.is_empty());
    }

    #[test]
    fn directory_listing_reads_an_entry_name_carrying_a_gt() {
        // A `>` inside a quoted attribute value does not end the tag:
        // a file named `a>b.spec` is legal in OBS, and the listing
        // must read it instead of failing as malformed.
        let listing = parse_directory(
            "<directory name=\"foo\"><entry name=\"a>b.spec\" size=\"123\" mtime=\"1700000000\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" /></directory>",
        )
        .unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "a>b.spec");
        assert_eq!(listing.entries[0].size, Some(123));
    }

    #[test]
    fn directory_listing_parses_the_link_error_and_defaults_the_package() {
        // The error rides its own field: a linkinfo can name its
        // target and still carry an expansion error.
        let listing = parse_directory(
            "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\" error=\"expansion failed\"/></directory>",
        )
        .unwrap();
        assert_eq!(
            listing.linkinfo,
            Some(("openSUSE:Factory".to_string(), "foo".to_string()))
        );
        assert_eq!(listing.link_error.as_deref(), Some("expansion failed"));
        // A linkinfo without a package points at the same package
        // in the parent project, from the `<directory name>`.
        let listing = parse_directory(
            "<directory name=\"home:Admin/foo\"><linkinfo project=\"openSUSE:Factory\"/></directory>",
        )
        .unwrap();
        assert_eq!(
            listing.linkinfo,
            Some(("openSUSE:Factory".to_string(), "foo".to_string()))
        );
        assert_eq!(listing.link_error, None);
        // A linkinfo without a project names no target, but its
        // error still reads.
        let listing = parse_directory(
            "<directory name=\"home:Admin/foo\"><linkinfo error=\"no project\"/></directory>",
        )
        .unwrap();
        assert_eq!(listing.linkinfo, None);
        assert_eq!(listing.link_error.as_deref(), Some("no project"));
        // A `>` inside the error text does not end the tag: the
        // tag end is scanned quote-aware.
        let listing = parse_directory(
            "<directory name=\"home:Admin/foo\"><linkinfo project=\"openSUSE:Factory\" package=\"foo\" error=\"a > b\"/></directory>",
        )
        .unwrap();
        assert_eq!(listing.link_error.as_deref(), Some("a > b"));
        // No linkinfo at all: no target, no error.
        let listing = parse_directory("<directory name=\"home:Admin/foo\"></directory>").unwrap();
        assert_eq!(listing.linkinfo, None);
        assert_eq!(listing.link_error, None);
    }

    #[test]
    fn directory_listing_rejects_non_hex_srcmd5() {
        // The srcmd5 pins the revision the entries belong to: a
        // non-hex value is a malformed listing, never a revision
        // to download against.
        assert_eq!(
            parse_directory("<directory name=\"foo\" srcmd5=\"aaa\"></directory>")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        assert_eq!(
            parse_directory(
                "<directory name=\"foo\" srcmd5=\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"></directory>"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::ServerError
        );
    }

    #[test]
    fn directory_listing_rejects_wrong_length_srcmd5() {
        // 31 and 33 hex digits: the length is part of the shape.
        assert!(
            parse_directory(
                "<directory name=\"foo\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"></directory>"
            )
            .is_err()
        );
        assert!(
            parse_directory(
                "<directory name=\"foo\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"></directory>"
            )
            .is_err()
        );
    }

    #[test]
    fn directory_listing_rejects_non_hex_entry_md5() {
        // An entry md5 reaches the terminal verbatim through the
        // binary note: a non-hex value is a malformed listing,
        // never a checksum to carry.
        assert!(parse_directory(
            "<directory name=\"foo\"><entry name=\"foo.bin\" md5=\"not-a-checksum\" size=\"123\" mtime=\"1700000000\"/></directory>"
        )
        .is_err());
        // 31 hex digits: the length is part of the shape.
        assert!(parse_directory(
            "<directory name=\"foo\"><entry name=\"foo.bin\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"123\" mtime=\"1700000000\"/></directory>"
        )
        .is_err());
        // An escape sequence in the md5 is not a checksum either.
        assert!(parse_directory(
            "<directory name=\"foo\"><entry name=\"foo.bin\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\u{1b}[2J\" size=\"123\" mtime=\"1700000000\"/></directory>"
        )
        .is_err());
    }

    #[test]
    fn directory_listing_accepts_32_hex_srcmd5() {
        // Lowercase and uppercase hex both read, carried verbatim.
        let listing = parse_directory(
            "<directory name=\"foo\" srcmd5=\"0123456789abcdef0123456789abcdef\"></directory>",
        )
        .unwrap();
        assert_eq!(
            listing.srcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        let listing = parse_directory(
            "<directory name=\"foo\" srcmd5=\"0123456789ABCDEF0123456789ABCDEF\"/>",
        )
        .unwrap();
        assert_eq!(
            listing.srcmd5.as_deref(),
            Some("0123456789ABCDEF0123456789ABCDEF")
        );
    }

    #[test]
    fn directory_listing_rejects_escape_sequence_in_srcmd5() {
        // An escape sequence smuggled into the md5 unescapes to a
        // value that is not 32 hex digits, so the listing is
        // malformed.
        assert!(parse_directory(
            "<directory name=\"foo\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&amp;\"></directory>"
        )
        .is_err());
    }

    #[test]
    fn directory_listing_rejects_malformed_bodies() {
        // Not a directory document at all.
        assert!(parse_directory("").is_err());
        assert!(parse_directory("<collection matches=\"0\"></collection>").is_err());
        assert!(parse_directory("<directorylisting></directorylisting>").is_err());
        // Unterminated, or a missing close tag.
        assert!(parse_directory("<directory name=\"foo\">").is_err());
        assert!(parse_directory("<directory name=\"foo\"><entry name=\"x\"/>").is_err());
        // Trailing garbage after the closing tag.
        assert!(parse_directory("<directory></directory> junk").is_err());
        // Trailing garbage after a self-closing root is malformed too:
        // the envelope owns the trailing check in both arms.
        assert!(parse_directory("<directory name=\"foo\"/> junk").is_err());
        // An entry without a name, or with a non-numeric size/mtime.
        // A whitespace-only name is no name: the shared `tag_attr`
        // rule reads it as absent, so the listing is malformed.
        assert!(parse_directory("<directory><entry name=\" \"/></directory>").is_err());
        assert!(parse_directory("<directory><entry md5=\"abc\"/></directory>").is_err());
        assert!(
            parse_directory("<directory><entry name=\"x\" size=\"big\"/></directory>").is_err()
        );
        assert!(
            parse_directory("<directory><entry name=\"x\" mtime=\"soon\"/></directory>").is_err()
        );
        // An unterminated entry tag.
        assert!(parse_directory("<directory><entry name=\"x\"</directory>").is_err());
    }

    #[test]
    fn directory_listing_accepts_an_xml_prolog() {
        // The server may emit an XML prolog before the directory
        // element; the result is the same as without one.
        let listing = parse_directory(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><directory name=\"foo\"><entry name=\"foo.spec\"/></directory>",
        )
        .unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "foo.spec");
        // Bare prolog, and whitespace/newline between prolog and element.
        assert!(
            parse_directory("<?xml?><directory name=\"foo\"/>")
                .unwrap()
                .entries
                .is_empty()
        );
        assert!(
            parse_directory("<?xml version=\"1.0\"?>\n<directory name=\"foo\"/>")
                .unwrap()
                .entries
                .is_empty()
        );
        // A prolog that never terminates is malformed, not an empty listing.
        assert!(parse_directory("<?xml version=\"1.0\" <directory></directory>").is_err());
        assert!(parse_directory("<?xml version=\"1.0\"").is_err());
        // `<?xmlfoo` is not a prolog at all: the guard rejects it as
        // malformed rather than skipping a prefix that is not one.
        assert!(parse_directory("<?xmlfoo version=\"1.0\"?><directory></directory>").is_err());
    }

    #[test]
    fn directory_listing_malformed_error_carries_response_preview() {
        // The failure stays fail-closed, but the error names what was
        // received, so the caller can diagnose it.
        let err = parse_directory("garbage").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("garbage"), "{}", err.context);
        // A long body is capped: the preview carries the head, not the tail.
        let long = format!("<collection>{}</collection>", "x".repeat(3000));
        let err = parse_directory(&long).unwrap_err();
        assert!(err.context.contains("... [truncated,"), "{}", err.context);
        assert!(!err.context.contains(&"x".repeat(3000)), "{}", err.context);
        // An empty body still fails closed, and says so.
        let err = parse_directory("").unwrap_err();
        assert!(err.context.contains("<empty response>"), "{}", err.context);
    }

    #[test]
    fn directory_listing_self_closing_is_empty() {
        let listing = parse_directory("<directory name=\"foo\"/>").unwrap();
        assert!(listing.entries.is_empty());
        assert_eq!(listing.linkinfo, None);
    }

    #[test]
    fn directory_listing_without_linkinfo_is_none() {
        let listing = parse_directory("<directory><entry name=\"foo.spec\"/></directory>").unwrap();
        assert_eq!(listing.linkinfo, None);
    }

    #[test]
    fn commitfilelist_rejects_an_unknown_serviceinfo_code() {
        // The commit-filelist answer and the listing read share one
        // serviceinfo code reader: an unknown code is malformed in
        // both, so the commit path never refreshes the base mid-run
        // on a code it does not know.
        assert!(
            parse_commitfilelist_response("<directory><serviceinfo code=\"queued\"/></directory>")
                .is_err()
        );
        assert!(parse_directory("<directory><serviceinfo code=\"queued\"/></directory>").is_err());
    }

    #[test]
    fn commitfilelist_ignores_a_serviceinformation_element() {
        // The tag name must end at the serviceinfo element: a
        // `<serviceinformation code="running">` is not a serviceinfo
        // element in either reader.
        let answer = parse_commitfilelist_response(
            "<directory><serviceinformation code=\"running\"/></directory>",
        )
        .unwrap();
        assert!(!answer.service_running);
        let listing =
            parse_directory("<directory><serviceinformation code=\"running\"/></directory>")
                .unwrap();
        assert_eq!(listing.serviceinfo, None);
    }

    #[test]
    fn directory_listing_rejects_non_hex_serviceinfo_md5() {
        // The md5s are checksums, not free text: a non-hex value is
        // a malformed listing, never a state to carry — it would
        // reach the terminal verbatim through the state render and
        // be presented as a checksum.
        assert_eq!(
            parse_directory(
                "<directory><serviceinfo code=\"running\" xsrcmd5=\"aaa\"/></directory>"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::ServerError
        );
        assert_eq!(
            parse_directory(
                "<directory><serviceinfo code=\"running\" lsrcmd5=\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"/></directory>"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::ServerError
        );
    }

    #[test]
    fn directory_listing_rejects_wrong_length_serviceinfo_md5() {
        // 31 and 33 hex digits: the length is part of the shape.
        assert!(parse_directory(
            "<directory><serviceinfo code=\"running\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>"
        )
        .is_err());
        assert!(parse_directory(
            "<directory><serviceinfo code=\"running\" lsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/></directory>"
        )
        .is_err());
    }

    #[test]
    fn directory_listing_accepts_32_hex_serviceinfo_md5() {
        // Lowercase and uppercase hex both read, carried verbatim.
        let listing = parse_directory(
            "<directory><serviceinfo code=\"succeeded\" xsrcmd5=\"0123456789abcdef0123456789abcdef\" lsrcmd5=\"0123456789ABCDEF0123456789ABCDEF\"/></directory>",
        )
        .unwrap();
        let state = listing.serviceinfo.unwrap();
        assert_eq!(
            state.xsrcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            state.lsrcmd5.as_deref(),
            Some("0123456789ABCDEF0123456789ABCDEF")
        );
    }

    #[test]
    fn directory_listing_rejects_control_characters_in_serviceinfo_md5() {
        // An escape sequence smuggled into the md5 would reach the
        // terminal through the state render: it is not 32 hex
        // digits, so the listing is malformed.
        assert!(parse_directory(
            "<directory><serviceinfo code=\"running\" xsrcmd5=\"\u{1b}[31maaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>"
        )
        .is_err());
    }

    #[test]
    fn directory_listing_reads_a_blank_paired_serviceinfo_error_as_failure_without_text() {
        // A blank paired `<error>` carries no text but the failure stands: the element is present, so the read stays on element_text and the error stays None.
        let listing = parse_directory(
            "<directory><serviceinfo code=\"failed\"><error></error></serviceinfo></directory>",
        )
        .unwrap();
        let state = listing.serviceinfo.unwrap();
        assert_eq!(state.error, None);
    }

    #[test]
    fn directory_listing_rejects_an_unclosed_serviceinfo_error() {
        assert!(
            parse_directory(
                "<directory><serviceinfo code=\"failed\"><error></serviceinfo></directory>"
            )
            .is_err()
        );
    }

    #[test]
    fn directory_listing_rejects_a_text_carrying_second_serviceinfo_error() {
        // A text-carrying `<error>` behind a first no-text one must not be silently dropped: the server writes at most one.
        assert!(parse_directory(
            "<directory><serviceinfo code=\"failed\"><error/><error>boom</error></serviceinfo></directory>"
        )
        .is_err());
    }

    #[test]
    fn cat_reads_the_file() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.0\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "Name: foo\nVersion: 1.0\n"
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec".to_string(),
                true
            )]
        );
    }

    #[test]
    fn scmsync_commit_uses_the_authenticated_read_when_credentials_are_held() {
        // With credentials held, the sync record is read through
        // the authenticated route: the public read of a hidden
        // package burns the full poll before it fails.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1\ncommit: abcdef0123456789abcdef0123456789abcdef01\nurl: https://example.com/foo\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.scmsync_commit("home:alice", "foo").unwrap(),
            Some("abcdef0123456789abcdef0123456789abcdef01".to_string())
        );
        assert!(!http.get_calls().is_empty());
        assert!(http.get_calls().iter().all(|(_, authed)| *authed));
    }

    #[test]
    fn scmsync_commit_without_a_commit_line_is_none() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1\nurl: https://example.com/foo\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(client.scmsync_commit("home:alice", "foo").unwrap(), None);
    }

    #[test]
    fn cat_bytes_reads_raw_bytes() {
        // A legacy-encoded `.changes` file: `cat` transcodes it, `cat_bytes` returns the bytes as-is.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
            b"Fix the th\xe9\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat_bytes("openSUSE:Factory", "foo", "foo.changes", None)
                .unwrap(),
            b"Fix the th\xe9\n"
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes".to_string(),
                true
            )]
        );
    }

    #[test]
    fn cat_transcodes_a_legacy_changes_file() {
        // A `.changes` file in a legacy encoding reads as the characters it holds, like the disk read.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
            b"Fix the th\xe9\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat("openSUSE:Factory", "foo", "foo.changes", None)
                .unwrap(),
            "Fix the th\u{e9}\n"
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes".to_string(),
                true
            )]
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn cat_transcodes_an_uppercase_changes_suffix() {
        // A `.CHANGES` upload is the same file: the suffix match is case-insensitive.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.CHANGES",
            b"Fix the th\xe9\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat("openSUSE:Factory", "foo", "foo.CHANGES", None)
                .unwrap(),
            "Fix the th\u{e9}\n"
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.CHANGES".to_string(),
                true
            )]
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn cat_reads_other_files_with_the_strict_read() {
        // Any other file stays on the strict read: only `.changes`
        // files transcode and only `.spec` files read lossy.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_service",
            "<services/>\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat("openSUSE:Factory", "foo", "_service", None)
                .unwrap(),
            "<services/>\n"
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_service".to_string(),
                true
            )]
        );
        assert!(http.get_bytes_calls().is_empty());
    }

    #[test]
    fn cat_reads_a_spec_lossily() {
        // One non-UTF8 byte in a `.spec` reads as the replacement
        // character, like the local disk read — never a refusal.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            b"Name: foo\n# bar\xff\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "Name: foo\n# bar\u{fffd}\n"
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec".to_string(),
                true
            )]
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn cat_expanded_reads_a_spec_lossily_like_cat() {
        // The two reads agree on the same non-UTF8 `.spec` bytes:
        // both lossy-decode, so the validators and the diffs read
        // the same text the plain read does.
        let bytes = b"Name: foo\n# bar\xff\n";
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            bytes,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let plain = client
            .cat("openSUSE:Factory", "foo", "foo.spec", None)
            .unwrap();
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?expand=1",
            bytes,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client
            .cat_expanded("openSUSE:Factory", "foo", "foo.spec", None)
            .unwrap();
        assert_eq!(plain, "Name: foo\n# bar\u{fffd}\n");
        assert_eq!(expanded, plain);
    }

    #[test]
    fn cat_at_revision_passes_rev() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?rev=2",
            "Name: foo\nVersion: 1.0\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat(
                    "openSUSE:Factory",
                    "foo",
                    "foo.spec",
                    Some(RevisionSpec::Rev(2))
                )
                .unwrap(),
            "Name: foo\nVersion: 1.0\n"
        );
    }

    #[test]
    fn cat_at_srcmd5_passes_the_hash_as_rev() {
        let hash = "0123456789abcdef0123456789abcdef";
        let http = FakeHttp::new().with_get(
            &format!("https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?rev={hash}"),
            "Name: foo\nVersion: 1.0\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat(
                    "openSUSE:Factory",
                    "foo",
                    "foo.spec",
                    Some(RevisionSpec::Md5(hash.to_string()))
                )
                .unwrap(),
            "Name: foo\nVersion: 1.0\n"
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                format!("https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?rev={hash}"),
                true
            )]
        );
    }

    #[test]
    fn cat_rejects_bad_inputs() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .cat("openSUSE:Factory", "foo/bar", "foo.spec", None)
                .is_err()
        );
        assert!(
            client
                .cat("openSUSE:Factory", "foo", ".hidden", None)
                .is_err()
        );
        assert!(client.cat("openSUSE:Factory", "foo", "a/b", None).is_err());
        assert!(
            client
                .cat(
                    "openSUSE:Factory",
                    "foo",
                    "foo.spec",
                    Some(RevisionSpec::Rev(0))
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn cat_bytes_capped_reads_first_bytes_with_a_range_header() {
        // The capped read sends the Range header for the first
        // max_bytes + 1 bytes on the authenticated source URL, and
        // returns the bytes as-is when the file fits the cap.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            b"Name: foo\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat_bytes_capped("openSUSE:Factory", "foo", "foo.spec", None, 1024)
                .unwrap(),
            b"Name: foo\n"
        );
        assert_eq!(
            http.get_bytes_with_headers_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec".to_string(),
                vec![("Range".to_string(), "bytes=0-1024".to_string())],
                1024
            )]
        );
    }

    #[test]
    fn cat_bytes_capped_reads_a_file_exactly_at_the_cap() {
        // A file exactly at the cap reads whole: the refusal fires
        // only past the cap, not on it.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            b"12345",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat_bytes_capped("openSUSE:Factory", "foo", "foo.spec", None, 5)
                .unwrap(),
            b"12345"
        );
    }

    #[test]
    fn cat_bytes_capped_refuses_a_file_over_the_cap() {
        // A file one byte over the cap refuses with the typed kind,
        // naming the file — the caller falls back or escalates on
        // the kind, not on the message.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            b"123456",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .cat_bytes_capped("openSUSE:Factory", "foo", "foo.spec", None, 5)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
    }

    #[test]
    fn cat_bytes_capped_rejects_bad_inputs() {
        // Same validation as `cat_bytes`, plus the cap itself: a
        // zero cap and a cap past the transport limit fail before
        // any request is made.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .cat_bytes_capped("openSUSE:Factory", "foo/bar", "foo.spec", None, 1024)
                .is_err()
        );
        assert!(
            client
                .cat_bytes_capped("openSUSE:Factory", "foo", "foo.spec", None, 0)
                .is_err()
        );
        assert!(
            client
                .cat_bytes_capped(
                    "openSUSE:Factory",
                    "foo",
                    "foo.spec",
                    None,
                    crate::http::MAX_BODY_BYTES + 1
                )
                .is_err()
        );
        assert!(http.get_bytes_with_headers_calls().is_empty());
    }

    #[test]
    fn cat_bytes_rejects_bad_inputs() {
        // The byte twin of `cat`: same validation, so the same bad
        // inputs fail before any request is made.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .cat_bytes("openSUSE:Factory", "foo/bar", "foo.changes", None)
                .is_err()
        );
        assert!(
            client
                .cat_bytes("openSUSE:Factory", "foo", ".hidden", None)
                .is_err()
        );
        assert!(
            client
                .cat_bytes("openSUSE:Factory", "foo", "a/b", None)
                .is_err()
        );
        assert!(
            client
                .cat_bytes(
                    "openSUSE:Factory",
                    "foo",
                    "foo.changes",
                    Some(RevisionSpec::Rev(0))
                )
                .is_err()
        );
        assert!(http.get_bytes_calls().is_empty());
    }

    #[test]
    fn cat_missing_file_is_an_error() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/nope.spec",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .cat("openSUSE:Factory", "foo", "nope.spec", None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn authed_cat_reads_the_file_with_credentials() {
        // The authenticated twin of `cat`: the same file through
        // the `/source/` route with the client's credentials, so a
        // file on a hidden package reads instead of 404ing on the
        // public route — the filing-path freshness check reads
        // `_scmsync.obsinfo` through it.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1763900000\ncommit: abcdef1234567890abcdef1234567890abcdef12\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .authed_cat("home:alice", "foo", "_scmsync.obsinfo")
                .unwrap(),
            "mtime: 1763900000\ncommit: abcdef1234567890abcdef1234567890abcdef12\n"
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo".to_string(),
                true
            )]
        );
    }

    #[test]
    fn authed_cat_rejects_bad_inputs() {
        // The authenticated twin of `cat`: same validation, so the
        // same bad inputs fail before any request is made.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .authed_cat("openSUSE:Factory", "foo/bar", "foo.spec")
                .is_err()
        );
        assert!(
            client
                .authed_cat("openSUSE:Factory", "foo", ".hidden")
                .is_err()
        );
        assert!(client.authed_cat("openSUSE:Factory", "foo", "a/b").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn authed_cat_transcodes_a_legacy_changes_file() {
        // The authenticated twin of `cat` transcodes too: a Latin-1
        // base `.changes` reads instead of refusing, like `cat` on
        // the same base.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/home:alice/foo/foo.changes",
            b"Fix the th\xe9\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .authed_cat("home:alice", "foo", "foo.changes")
                .unwrap(),
            "Fix the th\u{e9}\n"
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo/foo.changes".to_string(),
                true
            )]
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn authed_cat_reads_a_spec_lossily() {
        // One non-UTF8 byte in a base `.spec` reads as the
        // replacement character on the authenticated route too.
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/home:alice/foo/foo.spec",
            b"Name: foo\n# bar\xff\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.authed_cat("home:alice", "foo", "foo.spec").unwrap(),
            "Name: foo\n# bar\u{fffd}\n"
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec".to_string(),
                true
            )]
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn cat_expanded_reads_the_effective_file_with_credentials() {
        // The expanded text read: the same file through the
        // `/source/` route with `?expand=1`, pinned to the listing's
        // revision — a linked package's spec reads from its link
        // target instead of 404ing on the link path.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
            "Name: foo\nVersion: 2.0\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat_expanded("home:alice", "foo", "foo.spec", Some(RevisionSpec::Rev(7)))
                .unwrap(),
            "Name: foo\nVersion: 2.0\n"
        );
        assert!(http.get_calls().is_empty());
        // The `.spec` read goes through `get_bytes`, not `get`:
        // the URL and the authenticated flag pin the routing.
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn cat_expanded_reads_the_authenticated_route() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?expand=1",
            "Name: foo\nVersion: 2.0\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat_expanded("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "Name: foo\nVersion: 2.0\n"
        );
        assert!(http.get_calls().is_empty());
        // The `.spec` read goes through `get_bytes`, not `get`:
        // the URL and the authenticated flag pin the routing.
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?expand=1"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn cat_expanded_transcodes_a_legacy_changes_file() {
        let http = FakeHttp::new().with_get_bytes(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes?expand=1",
            b"Fix the th\xe9\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .cat_expanded("openSUSE:Factory", "foo", "foo.changes", None)
                .unwrap(),
            "Fix the th\u{e9}\n"
        );
        assert!(http.get_calls().is_empty());
        // The `.changes` read goes through `get_bytes`, not `get`:
        // the URL and the authenticated flag pin the routing.
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes?expand=1"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn cat_expanded_rejects_bad_inputs_and_a_sha_rev() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .cat_expanded("openSUSE:Factory", "foo/bar", "foo.spec", None)
                .is_err()
        );
        assert!(
            client
                .cat_expanded("openSUSE:Factory", "foo", ".hidden", None)
                .is_err()
        );
        assert!(
            client
                .cat_expanded("openSUSE:Factory", "foo", "a/b", None)
                .is_err()
        );
        let sha = RevisionSpec::parse(&"a".repeat(40)).unwrap();
        assert!(
            client
                .cat_expanded("openSUSE:Factory", "foo", "foo.spec", Some(sha))
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    /// A scratch destination for a download test: unique per test
    /// name, removed before use so the exclusive create succeeds.
    fn download_dest(name: &str) -> std::path::PathBuf {
        let path = crate::env::temp_dir().join(format!(
            "geectl-download-source-{name}-{}.bin",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn download_source_to_file_streams_binary_bytes_to_disk() {
        // Bytes `cat` cannot carry (NULs, non-UTF-8) stream to disk
        // through the authenticated source route.
        let bytes: &[u8] = &[0xED, 0xAB, 0x00, 0xEE, 0xDB, 0xFF, 0xFE];
        let http = FakeHttp::new().with_get_to_file(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz",
            bytes,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("binary");
        let written = client
            .download_source_to_file("openSUSE:Factory", "foo", "foo-1.0.tar.gz", None, &path)
            .unwrap();
        assert_eq!(written, bytes.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), bytes.to_vec());
        assert_eq!(
            http.get_to_file_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz".to_string(),
                true
            )]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn download_source_to_file_streams_a_body_over_the_cap_to_disk() {
        // A body over the transport's 100 MiB cap streams to disk
        // instead of failing: the point of the streamed download.
        let bytes = vec![b'a'; crate::http::MAX_BODY_BYTES + 1];
        let http = FakeHttp::new().with_get_to_file(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz",
            &bytes,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("over-cap");
        let written = client
            .download_source_to_file("openSUSE:Factory", "foo", "foo-1.0.tar.gz", None, &path)
            .unwrap();
        assert_eq!(written, bytes.len() as u64);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), bytes.len() as u64);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn download_source_expanded_to_file_uses_the_authed_route_with_expand() {
        // A linked package's files resolve only with `expand=1`,
        // through the authenticated source endpoint — the public
        // route serves the link's own files.
        let bytes: &[u8] = b"Name: bar\n";
        let http = FakeHttp::new().with_get_to_file(
            "https://api.opensuse.org/source/home:alice/foo-link/bar.spec?expand=1",
            bytes,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("expanded");
        let written = client
            .download_source_expanded_to_file("home:alice", "foo-link", "bar.spec", None, &path)
            .unwrap();
        assert_eq!(written, bytes.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), bytes.to_vec());
        assert_eq!(
            http.get_to_file_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo-link/bar.spec?expand=1".to_string(),
                true
            )]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn download_source_expanded_to_file_with_rev_passes_expand_and_rev() {
        // The expanded download composes `?expand=1&rev=...`: the
        // expansion and the revision pin travel together.
        let url_rev = "https://api.opensuse.org/source/home:alice/foo-link/bar.spec?expand=1&rev=2";
        let url_md5 = "https://api.opensuse.org/source/home:alice/foo-link/bar.spec?expand=1&rev=aabbccddaabbccddaabbccddaabbccdd";
        let http = FakeHttp::new()
            .with_get_to_file(url_rev, b"Name: bar\n")
            .with_get_to_file(url_md5, b"Name: bar\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("expanded-rev");
        let written = client
            .download_source_expanded_to_file(
                "home:alice",
                "foo-link",
                "bar.spec",
                Some(&RevisionSpec::Rev(2)),
                &path,
            )
            .unwrap();
        assert_eq!(written, 10);
        let _ = std::fs::remove_file(&path);
        let path = download_dest("expanded-md5");
        let md5 = RevisionSpec::parse("AABBCCDDAABBCCDDAABBCCDDAABBCCDD").unwrap();
        let written = client
            .download_source_expanded_to_file(
                "home:alice",
                "foo-link",
                "bar.spec",
                Some(&md5),
                &path,
            )
            .unwrap();
        assert_eq!(written, 10);
        assert_eq!(
            http.get_to_file_calls(),
            vec![(url_rev.to_string(), true), (url_md5.to_string(), true)]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn download_source_routed_to_file_routes_on_the_expanded_flag() {
        // The routed download takes the authenticated expanded route
        // for a linked package and the plain authenticated download
        // otherwise: the one route split, decided by the flag, not
        // by the caller.
        let bytes: &[u8] = b"Name: bar\n";
        let http = FakeHttp::new()
            .with_get_to_file(
                "https://api.opensuse.org/source/home:alice/foo-link/bar.spec?expand=1",
                bytes,
            )
            .with_get_to_file(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz",
                bytes,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("routed-expanded");
        let written = client
            .download_source_routed_to_file("home:alice", "foo-link", "bar.spec", None, &path, true)
            .unwrap();
        assert_eq!(written, bytes.len() as u64);
        let _ = std::fs::remove_file(&path);
        let path = download_dest("routed-plain");
        let written = client
            .download_source_routed_to_file(
                "openSUSE:Factory",
                "foo",
                "foo-1.0.tar.gz",
                None,
                &path,
                false,
            )
            .unwrap();
        assert_eq!(written, bytes.len() as u64);
        assert_eq!(
            http.get_to_file_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo-link/bar.spec?expand=1"
                        .to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz"
                        .to_string(),
                    true
                ),
            ]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn download_source_to_file_at_revision_passes_rev_number_and_md5() {
        // Both rev forms go into `?rev=` verbatim: a number as
        // itself, an md5 lowercase (an uppercase md5 normalizes).
        let url_rev = "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz?rev=2";
        let url_md5 = "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz?rev=aabbccddaabbccddaabbccddaabbccdd";
        let http = FakeHttp::new()
            .with_get_to_file(url_rev, &[1])
            .with_get_to_file(url_md5, &[2]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("rev-number");
        let written = client
            .download_source_to_file(
                "openSUSE:Factory",
                "foo",
                "foo-1.0.tar.gz",
                Some(&RevisionSpec::Rev(2)),
                &path,
            )
            .unwrap();
        assert_eq!(written, 1);
        let _ = std::fs::remove_file(&path);
        let path = download_dest("rev-md5");
        let md5 = RevisionSpec::parse("AABBCCDDAABBCCDDAABBCCDDAABBCCDD").unwrap();
        let written = client
            .download_source_to_file(
                "openSUSE:Factory",
                "foo",
                "foo-1.0.tar.gz",
                Some(&md5),
                &path,
            )
            .unwrap();
        assert_eq!(written, 1);
        assert_eq!(
            http.get_to_file_calls(),
            vec![(url_rev.to_string(), true), (url_md5.to_string(), true)]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn download_source_to_file_rejects_bad_inputs() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("bad-inputs");
        assert!(
            client
                .download_source_to_file(
                    "openSUSE:Factory",
                    "foo/bar",
                    "foo-1.0.tar.gz",
                    None,
                    &path
                )
                .is_err()
        );
        assert!(
            client
                .download_source_to_file("openSUSE:Factory", "foo", ".hidden", None, &path)
                .is_err()
        );
        assert!(
            client
                .download_source_to_file("openSUSE:Factory", "foo", "a/b", None, &path)
                .is_err()
        );
        assert!(
            client
                .download_source_to_file(
                    "openSUSE:Factory",
                    "foo",
                    "foo-1.0.tar.gz",
                    Some(&RevisionSpec::Rev(0)),
                    &path
                )
                .is_err()
        );
        assert!(http.get_to_file_calls().is_empty());
    }

    #[test]
    fn download_paths_refuse_a_sha_and_zero() {
        // Both download paths guard like the read leaves: a SHA
        // or a zero revision never reaches the server as `?rev=`.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("refuse-sha-zero");
        let sha = RevisionSpec::Sha("a".repeat(40));
        for rev in [Some(&sha), Some(&RevisionSpec::Rev(0))] {
            assert_eq!(
                client
                    .download_source_to_file(
                        "openSUSE:Factory",
                        "foo",
                        "foo-1.0.tar.gz",
                        rev,
                        &path
                    )
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(
                client
                    .download_source_expanded_to_file(
                        "openSUSE:Factory",
                        "foo",
                        "foo-1.0.tar.gz",
                        rev,
                        &path
                    )
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput
            );
        }
        assert!(http.get_to_file_calls().is_empty());
    }

    #[test]
    fn download_source_to_file_missing_file_is_an_error() {
        let http = FakeHttp::new().with_get_to_file_error_sequence(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/nope.tar.gz",
            &[ErrorKind::NotFound],
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("missing");
        let err = client
            .download_source_to_file("openSUSE:Factory", "foo", "nope.tar.gz", None, &path)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(!path.exists());
    }

    #[test]
    fn download_source_to_file_refuses_a_pre_existing_destination() {
        // The transport creates exclusively: a destination that
        // already exists is an error, never a truncation.
        let http = FakeHttp::new().with_get_to_file(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz",
            &[1, 2, 3],
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let path = download_dest("pre-existing");
        std::fs::write(&path, [9, 9]).unwrap();
        let err = client
            .download_source_to_file("openSUSE:Factory", "foo", "foo-1.0.tar.gz", None, &path)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), vec![9, 9]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn list_files_reads_the_listing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            DIRECTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let listing = client
            .list_files("openSUSE:Factory", "foo", None, false)
            .unwrap();
        assert_eq!(
            listing.srcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(listing.entries.len(), 3);
        assert_eq!(listing.entries[0].name, "foo.spec");
        assert_eq!(listing.entries[2].name, "_link");
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                true
            )]
        );
    }

    #[test]
    fn list_files_at_revision_passes_rev() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=2",
            DIRECTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let listing = client
            .list_files(
                "openSUSE:Factory",
                "foo",
                Some(&RevisionSpec::Rev(2)),
                false,
            )
            .unwrap();
        assert_eq!(listing.entries.len(), 3);
        assert_eq!(listing.entries[0].name, "foo.spec");
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=2".to_string(),
                true
            )]
        );
    }

    #[test]
    fn list_files_at_srcmd5_passes_the_hash_as_rev() {
        let hash = "0123456789abcdef0123456789abcdef";
        let http = FakeHttp::new().with_get(
            &format!("https://api.opensuse.org/source/openSUSE:Factory/foo?rev={hash}"),
            DIRECTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let listing = client
            .list_files(
                "openSUSE:Factory",
                "foo",
                Some(&RevisionSpec::Md5(hash.to_string())),
                false,
            )
            .unwrap();
        assert_eq!(listing.entries.len(), 3);
        assert_eq!(
            http.get_calls(),
            vec![(
                format!("https://api.opensuse.org/source/openSUSE:Factory/foo?rev={hash}"),
                true
            )]
        );
    }

    #[test]
    fn list_files_rejects_rev_zero() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .list_files(
                "openSUSE:Factory",
                "foo",
                Some(&RevisionSpec::Rev(0)),
                false,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn list_files_include_deleted_passes_deleted_1() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo?deleted=1",
            DIRECTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let listing = client
            .list_files("openSUSE:Factory", "foo", None, true)
            .unwrap();
        assert_eq!(listing.entries.len(), 3);
        assert_eq!(listing.entries[0].name, "foo.spec");
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?deleted=1".to_string(),
                true
            )]
        );
    }

    #[test]
    fn list_files_at_revision_with_include_deleted_passes_both() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=2&deleted=1",
            DIRECTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let listing = client
            .list_files("openSUSE:Factory", "foo", Some(&RevisionSpec::Rev(2)), true)
            .unwrap();
        assert_eq!(listing.entries.len(), 3);
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=2&deleted=1".to_string(),
                true
            )]
        );
    }

    #[test]
    fn list_files_include_deleted_without_credentials_fails_closed() {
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
    fn list_packages_reads_entry_names() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory><entry name=\"foo\"/><entry name=\"multibuild-pkg:flavor1\"/><entry name=\"multibuild-pkg:flavor2\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.list_packages("openSUSE:Factory").unwrap(),
            vec![
                "foo".to_string(),
                "multibuild-pkg:flavor1".to_string(),
                "multibuild-pkg:flavor2".to_string(),
            ]
        );
    }

    #[test]
    fn list_packages_authenticated_reads_the_credentialed_route() {
        // The credentialed listing, not the public one: the
        // embargoed incidents the patchinfo pre-check must see
        // are invisible on the public route.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Maintenance:1234",
            "<directory><entry name=\"patchinfo\"/><entry name=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.list_packages("openSUSE:Maintenance:1234").unwrap(),
            vec!["patchinfo".to_string(), "foo".to_string()]
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Maintenance:1234".to_string(),
                true
            )]
        );
    }

    #[test]
    fn list_projects_returns_sorted_names() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source",
            "<directory><entry name=\"home:Bob\"/><entry name=\"openSUSE:Factory\"/><entry name=\"devel:languages:python\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.list_projects().unwrap(),
            vec![
                "devel:languages:python".to_string(),
                "home:Bob".to_string(),
                "openSUSE:Factory".to_string(),
            ]
        );
    }

    #[test]
    fn list_projects_uses_credentials() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source",
            "<directory><entry name=\"openSUSE:Factory\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.list_projects().unwrap(),
            vec!["openSUSE:Factory".to_string()]
        );
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/source".to_string(), true)]
        );
    }

    #[test]
    fn list_projects_malformed_body_is_error_not_empty() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source",
            "<collection></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.list_projects().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn list_calls_reject_bad_names() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .list_files("openSUSE:Factory", "foo/bar", None, false)
                .is_err()
        );
        assert!(client.list_packages("openSUSE:Factory/x").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn unified_diff_of_identical_contents_is_empty() {
        assert_eq!(unified_diff("a/x", "one\ntwo\n", "b/x", "one\ntwo\n"), "");
        assert_eq!(unified_diff("a/x", "", "b/x", ""), "");
    }

    #[test]
    fn unified_diff_shows_a_single_change_with_context() {
        let diff = unified_diff(
            "a/x",
            "one\ntwo\nthree\nfour\nfive\n",
            "b/x",
            "one\nTWO\nthree\nfour\nfive\n",
        );
        assert_eq!(
            diff,
            "--- a/x\n+++ b/x\n@@ -1,5 +1,5 @@\n one\n-two\n+TWO\n three\n four\n five\n"
        );
    }

    #[test]
    fn unified_diff_of_a_new_file_is_all_additions() {
        let diff = unified_diff("/dev/null", "", "b/new.txt", "hello\nworld\n");
        assert_eq!(
            diff,
            "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1,2 @@\n+hello\n+world\n"
        );
    }

    #[test]
    fn unified_diff_of_a_deleted_file_is_all_deletions() {
        let diff = unified_diff("a/old.txt", "hello\nworld\n", "/dev/null", "");
        assert_eq!(
            diff,
            "--- a/old.txt\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-hello\n-world\n"
        );
    }

    #[test]
    fn unified_diff_splits_distant_changes_into_hunks() {
        // Two changes ten lines apart: two hunks, three context lines
        // each, and no line from the middle in either hunk.
        let old: String = (1..=20).map(|n| format!("line {n}\n")).collect();
        let mut new = old.clone();
        new = new.replacen("line 2\n", "LINE 2\n", 1);
        new = new.replacen("line 18\n", "LINE 18\n", 1);
        let diff = unified_diff("a/x", &old, "b/x", &new);
        assert!(diff.contains("@@ -1,5 +1,5 @@\n"));
        assert!(diff.contains("@@ -15,6 +15,6 @@\n"));
        assert!(!diff.contains("line 10\n"));
        assert_eq!(diff.matches("@@").count(), 4);
    }

    const HISTORY_FIXTURE: &str = "<revisionlist>\
        <revision rev=\"1\" vrev=\"1\">\
        <srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5>\
        <version>1.0</version><time>1700000000</time><user>Admin</user>\
        <comment>Initial import</comment>\
        </revision>\
        <revision rev=\"2\" vrev=\"1\">\
        <srcmd5>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</srcmd5>\
        <version>1.1</version><time>1700000001</time><user>Admin</user>\
        <comment>Update to 1.1</comment>\
        </revision>\
        <revision rev=\"3\" vrev=\"1\">\
        <srcmd5>cccccccccccccccccccccccccccccccc</srcmd5>\
        <version>1.2</version><time>1700000002</time><user>Admin</user>\
        <comment>Update to 1.2</comment><requestid>123</requestid>\
        </revision>\
        </revisionlist>";

    #[test]
    fn history_parses_in_server_order() {
        let entries = parse_history(HISTORY_FIXTURE).unwrap();
        assert_eq!(entries.len(), 3);
        // Server order is oldest first: the parser preserves it.
        assert_eq!(entries[0].rev, 1);
        assert_eq!(entries[2].rev, 3);
        assert_eq!(entries[2].vrev, 1);
        assert_eq!(
            entries[2].srcmd5.as_deref(),
            Some("cccccccccccccccccccccccccccccccc")
        );
        assert_eq!(entries[2].version.as_deref(), Some("1.2"));
        assert_eq!(entries[2].time, Some(1_700_000_002));
        assert_eq!(entries[2].user.as_deref(), Some("Admin"));
        assert_eq!(entries[2].comment.as_deref(), Some("Update to 1.2"));
        assert_eq!(entries[2].request_id.as_deref(), Some("123"));
        // The second entry carries no request id.
        assert_eq!(entries[1].rev, 2);
        assert_eq!(entries[1].request_id, None);
    }

    #[test]
    fn history_rejects_a_blank_time_or_srcmd5() {
        // A present-but-blank typed field is malformed, not absent: the blank-to-absent rule covers free text, not a timestamp or a checksum.
        assert!(parse_history(
            "<revisionlist><revision rev=\"1\" vrev=\"1\"><time> </time></revision></revisionlist>"
        )
        .is_err());
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5> </srcmd5></revision></revisionlist>")
                .is_err()
        );
        // An entity naming whitespace is blank too: the check runs on the unescaped value.
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><time>&#32;</time></revision></revisionlist>")
                .is_err()
        );
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>&#32;</srcmd5></revision></revisionlist>")
                .is_err()
        );
        // An absent typed field still reads as absent.
        assert_eq!(
            parse_history(
                "<revisionlist><revision rev=\"1\" vrev=\"1\"></revision></revisionlist>"
            )
            .unwrap()[0]
                .time,
            None
        );
    }

    #[test]
    fn history_rejects_a_duplicate_time() {
        let err = parse_history(
            "<revisionlist><revision rev=\"1\" vrev=\"1\"><time>1</time><time>2</time></revision></revisionlist>",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("duplicate <time>"), "{}", err.context);
    }

    #[test]
    fn history_rejects_non_hex_srcmd5() {
        // The srcmd5 is a checksum, not free text: a non-hex
        // value is a malformed history, never an entry to record.
        assert_eq!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>aaa</srcmd5></revision></revisionlist>")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz</srcmd5></revision></revisionlist>")
                .is_err()
        );
    }

    #[test]
    fn history_rejects_wrong_length_srcmd5() {
        // 31 and 33 hex digits: the length is part of the shape.
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5></revision></revisionlist>")
                .is_err()
        );
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</srcmd5></revision></revisionlist>")
                .is_err()
        );
    }

    #[test]
    fn history_accepts_32_hex_srcmd5() {
        // Lowercase and uppercase hex both read, carried verbatim.
        let entries = parse_history(
            "<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>0123456789abcdef0123456789abcdef</srcmd5></revision></revisionlist>",
        )
        .unwrap();
        assert_eq!(
            entries[0].srcmd5.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        let entries = parse_history(
            "<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>0123456789ABCDEF0123456789ABCDEF</srcmd5></revision></revisionlist>",
        )
        .unwrap();
        assert_eq!(
            entries[0].srcmd5.as_deref(),
            Some("0123456789ABCDEF0123456789ABCDEF")
        );
        // A revision without one still parses: the srcmd5 is None.
        let entries = parse_history(
            "<revisionlist><revision rev=\"1\" vrev=\"1\"></revision></revisionlist>",
        )
        .unwrap();
        assert_eq!(entries[0].srcmd5, None);
    }

    #[test]
    fn history_rejects_escape_sequence_in_srcmd5() {
        // An escape sequence smuggled into the md5 unescapes to a
        // value that is not 32 hex digits, so the history is
        // malformed.
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&amp;</srcmd5></revision></revisionlist>")
                .is_err()
        );
    }

    #[test]
    fn history_rejects_malformed_bodies() {
        assert!(parse_history("").is_err());
        assert!(parse_history("<collection matches=\"0\"></collection>").is_err());
        assert!(parse_history("<revisionlists></revisionlists>").is_err());
        assert!(parse_history("<revisionlist>").is_err());
        assert!(
            parse_history("<revisionlist><revision vrev=\"1\"></revision></revisionlist>").is_err()
        );
        assert!(
            parse_history(
                "<revisionlist><revision rev=\"x\" vrev=\"1\"></revision></revisionlist>"
            )
            .is_err()
        );
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"><time>soon</time></revision></revisionlist>").is_err()
        );
        assert!(
            parse_history("<revisionlist><revision rev=\"1\" vrev=\"1\"></revisionlist>").is_err()
        );
        assert!(parse_history("<revisionlist/>").unwrap().is_empty());
    }

    #[test]
    fn parse_history_accepts_an_xml_prolog() {
        // The server may emit an XML prolog before the <revisionlist>
        // element; the result is the same as without one.
        let plain = "<revisionlist/>";
        let prolog = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{plain}");
        assert_eq!(
            parse_history(&prolog).unwrap(),
            parse_history(plain).unwrap()
        );
        // Bare prolog, and whitespace/newline between prolog and element.
        assert_eq!(
            parse_history(&format!("<?xml?>{plain}")).unwrap(),
            parse_history(plain).unwrap()
        );
        assert_eq!(
            parse_history(&format!("<?xml version=\"1.0\"?>\n{plain}")).unwrap(),
            parse_history(plain).unwrap()
        );
        // A prolog that never terminates is malformed, not a missing <revisionlist>.
        assert!(parse_history("<?xml version=\"1.0\" <revisionlist></revisionlist>").is_err());
        assert!(parse_history("<?xml version=\"1.0\"").is_err());
        // `<?xmlfoo` is not a prolog at all: the guard rejects it as
        // malformed rather than skipping a prefix that is not one.
        assert!(parse_history("<?xmlfoo version=\"1.0\"?><revisionlist></revisionlist>").is_err());
    }

    #[test]
    fn parse_history_malformed_error_carries_response_preview() {
        // The failure stays fail-closed, but the error names what was
        // received, so the caller can diagnose it.
        let err = parse_history("garbage").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("garbage"), "{}", err.context);
        // A long body is capped: the preview carries the head, not the tail.
        let long = format!("<collection>{}</collection>", "x".repeat(3000));
        let err = parse_history(&long).unwrap_err();
        assert!(err.context.contains("... [truncated,"), "{}", err.context);
        assert!(!err.context.contains(&"x".repeat(3000)), "{}", err.context);
        // An empty body still fails closed, and says so.
        let err = parse_history("").unwrap_err();
        assert!(err.context.contains("<empty response>"), "{}", err.context);
    }

    #[test]
    fn package_log_returns_newest_first() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            HISTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let entries = client
            .package_log("openSUSE:Factory", "foo", None, None)
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
        // The read carries the client's credentials.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_history".to_string(),
                true
            )]
        );
    }

    #[test]
    fn package_log_range_filters_preserving_order() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            HISTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        // `--revision=2` returns only r2.
        let entries = client
            .package_log(
                "openSUSE:Factory",
                "foo",
                Some(&RevisionRange::parse("2").unwrap()),
                None,
            )
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![2]
        );
        // `--revision=1:2` returns r2 then r1.
        let entries = client
            .package_log(
                "openSUSE:Factory",
                "foo",
                Some(&RevisionRange::parse("1:2").unwrap()),
                None,
            )
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![2, 1]
        );
        // An md5 range resolves through the history.
        let entries = client
            .package_log(
                "openSUSE:Factory",
                "foo",
                Some(
                    &RevisionRange::parse(
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    )
                    .unwrap(),
                ),
                None,
            )
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![2, 1]
        );
    }

    #[test]
    fn package_log_range_errors_are_fail_closed() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            HISTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        // An unknown md5 is an error, never an empty list.
        assert!(
            client
                .package_log(
                    "openSUSE:Factory",
                    "foo",
                    Some(&RevisionRange::parse("dddddddddddddddddddddddddddddddd").unwrap()),
                    None,
                )
                .is_err()
        );
        // A reversed range is an error.
        assert!(
            client
                .package_log(
                    "openSUSE:Factory",
                    "foo",
                    Some(&RevisionRange::parse("2:1").unwrap()),
                    None,
                )
                .is_err()
        );
    }

    #[test]
    fn package_log_limit_returns_only_the_newest_entries() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_history?limit=1",
                HISTORY_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_history?limit=2",
                HISTORY_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_history?limit=10",
                HISTORY_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let entries = client
            .package_log("openSUSE:Factory", "foo", None, Some(1))
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![3]
        );
        let entries = client
            .package_log("openSUSE:Factory", "foo", None, Some(2))
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![3, 2]
        );
        // A limit past the end returns the whole history.
        let entries = client
            .package_log("openSUSE:Factory", "foo", None, Some(10))
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
    }

    #[test]
    fn package_log_limit_zero_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            HISTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .package_log("openSUSE:Factory", "foo", None, Some(0))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The check runs before the read: no request is made.
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn package_log_range_and_limit_take_the_newest_of_the_range() {
        // With a range the limit truncates the ranged result: the
        // request carries no limit, so the range still resolves
        // against the full history.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            HISTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let entries = client
            .package_log(
                "openSUSE:Factory",
                "foo",
                Some(&RevisionRange::parse("1:2").unwrap()),
                Some(1),
            )
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![2]
        );
        let entries = client
            .package_log(
                "openSUSE:Factory",
                "foo",
                Some(&RevisionRange::parse("1:3").unwrap()),
                Some(2),
            )
            .unwrap();
        assert_eq!(
            entries.iter().map(|entry| entry.rev).collect::<Vec<_>>(),
            vec![3, 2]
        );
        // Both reads hit the plain history URL: no server-side limit
        // with a range.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_history".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_history".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn resolve_md5_to_rev_reads_the_numeric_revision_from_history() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            "<revisionlist><revision rev=\"3\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5><version>1.0</version><time>1282047302</time><user>alice</user><comment></comment><requestid>1</requestid></revision><revision rev=\"4\" vrev=\"1\"><srcmd5>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</srcmd5><version>1.1</version><time>1282047303</time><user>alice</user><comment></comment><requestid>2</requestid></revision></revisionlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .resolve_md5_to_rev(
                    "openSUSE:Factory",
                    "foo",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                )
                .unwrap(),
            (3, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string())
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_history".to_string(),
                true
            )]
        );
    }

    #[test]
    fn resolve_md5_to_rev_refuses_when_no_revision_carries_the_md5() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            "<revisionlist><revision rev=\"4\" vrev=\"1\"><srcmd5>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</srcmd5><version>1.1</version><time>1282047303</time><user>alice</user><comment></comment><requestid>2</requestid></revision></revisionlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .resolve_md5_to_rev(
                "openSUSE:Factory",
                "foo",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn resolve_md5_to_rev_refuses_when_two_revisions_carry_the_md5() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            "<revisionlist><revision rev=\"3\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5><version>1.0</version><time>1282047302</time><user>alice</user><comment></comment><requestid>1</requestid></revision><revision rev=\"4\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5><version>1.1</version><time>1282047303</time><user>alice</user><comment></comment><requestid>2</requestid></revision></revisionlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .resolve_md5_to_rev(
                "openSUSE:Factory",
                "foo",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn resolve_md5_to_rev_refuses_a_zero_revision() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            "<revisionlist><revision rev=\"0\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5><version>1.0</version><time>1282047302</time><user>alice</user><comment></comment><requestid>1</requestid></revision></revisionlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .resolve_md5_to_rev(
                "openSUSE:Factory",
                "foo",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn resolve_md5_to_rev_normalizes_an_uppercase_md5() {
        // The query no longer carries the md5, but the match and
        // the messages do: an uppercase md5 resolves to the same
        // entry as its lowercase form.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            "<revisionlist><revision rev=\"3\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5><version>1.0</version><time>1282047302</time><user>alice</user><comment></comment><requestid>1</requestid></revision></revisionlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .resolve_md5_to_rev(
                    "openSUSE:Factory",
                    "foo",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                )
                .unwrap(),
            (3, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string())
        );
    }

    #[test]
    fn resolve_md5_to_rev_reads_the_history_authenticated() {
        // A hidden package 404s on the public route: the resolve
        // reads the authenticated history, like package_log.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_history",
            "<revisionlist><revision rev=\"3\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5><version>1.0</version><time>1282047302</time><user>alice</user><comment></comment><requestid>1</requestid></revision></revisionlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .resolve_md5_to_rev(
                    "openSUSE:Factory",
                    "foo",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                )
                .unwrap(),
            (3, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string())
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_history".to_string(),
                true
            )]
        );
    }

    #[test]
    fn resolve_md5_to_rev_refuses_an_invalid_md5_without_a_request() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .resolve_md5_to_rev("openSUSE:Factory", "foo", "not-an-md5")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    fn patch_client() -> FakeHttp {
        let rev1 = "<directory><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/><entry name=\"old.txt\" md5=\"00000000000000000000000000000000\"/></directory>";
        let rev2 = "<directory><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/><entry name=\"new.txt\" md5=\"99999999999999999999999999999999\"/></directory>";
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=1",
                rev1,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=2",
                rev2,
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?rev=1",
                b"Name: foo\nVersion: 1.0\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?rev=2",
                b"Name: foo\nVersion: 1.1\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/new.txt?rev=2",
                b"fresh\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/old.txt?rev=1",
                b"stale\n",
            )
    }

    #[test]
    fn revision_patch_rev1_is_empty() {
        // Revision 1 of an existing package is an empty patch — but
        // the package is read first, so the call still reaches the
        // server.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=1",
            "<directory><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let patch = client.revision_patch("openSUSE:Factory", "foo", 1).unwrap();
        assert_eq!(patch.rev, 1);
        assert!(patch.files.is_empty());
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=1".to_string(),
                true
            )]
        );
    }

    #[test]
    fn revision_patch_rev1_missing_package_is_error() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=1",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .revision_patch("openSUSE:Factory", "foo", 1)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn revision_patch_classifies_added_modified_deleted() {
        let http = patch_client();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let patch = client.revision_patch("openSUSE:Factory", "foo", 2).unwrap();
        assert_eq!(patch.rev, 2);
        assert_eq!(
            patch
                .files
                .iter()
                .map(|file| (file.filename.as_str(), file.status))
                .collect::<Vec<_>>(),
            vec![
                ("foo.spec", FilePatchStatus::Modified),
                ("new.txt", FilePatchStatus::Added),
                ("old.txt", FilePatchStatus::Deleted),
            ]
        );
        let modified = &patch.files[0];
        assert!(modified.diff.contains("--- a/foo.spec\n+++ b/foo.spec\n"));
        assert!(modified.diff.contains("-Version: 1.0\n+Version: 1.1\n"));
        // A new file renders with `/dev/null` on the old side.
        assert!(
            patch.files[1]
                .diff
                .contains("--- /dev/null\n+++ b/new.txt\n")
        );
        assert!(patch.files[1].diff.contains("+fresh\n"));
        assert!(
            patch.files[2]
                .diff
                .contains("--- a/old.txt\n+++ /dev/null\n")
        );
        assert!(patch.files[2].diff.contains("-stale\n"));
    }

    #[test]
    fn revision_patch_rejects_rev_zero() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.revision_patch("openSUSE:Factory", "foo", 0).is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn diff_text_reads_a_non_utf8_spec_as_text() {
        // A `.spec` with one non-UTF8 byte diffs as text, like the
        // validators read it — it is never binary-marked. A
        // `.changes` file transcodes legacy bytes; any other
        // non-UTF-8 file is binary.
        assert_eq!(
            diff_text("foo.spec", b"Name: foo\n# bar\xff\n"),
            Some("Name: foo\n# bar\u{fffd}\n".to_string())
        );
        assert!(diff_text("foo.changes", b"-\xa0legacy\n").is_some());
        assert_eq!(diff_text("foo.tar.gz", &[0x00, 0xFF]), None);
    }

    #[test]
    fn revision_patch_lists_binary_files_and_diffs_the_rest() {
        // A version bump swaps the tarball: the revision lists both
        // tarballs binary with md5 and size, and still diffs the
        // spec — the call succeeds instead of failing on the first
        // non-UTF-8 byte.
        let rev1 = "<directory><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/><entry name=\"foo-1.0.tar.gz\" md5=\"11111111111111111111111111111111\" size=\"1234\"/></directory>";
        let rev2 = "<directory><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/><entry name=\"foo-1.1.tar.gz\" md5=\"22222222222222222222222222222222\" size=\"2345\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=1",
                rev1,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=2",
                rev2,
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?rev=1",
                b"Name: foo\nVersion: 1.0\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec?rev=2",
                b"Name: foo\nVersion: 1.1\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.0.tar.gz?rev=1",
                &[0x00, 0xFF, 0xFE, 0x89, b'P', b'N', b'G'],
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo-1.1.tar.gz?rev=2",
                &[0x1F, 0x8B, 0x08, 0xFF, 0x00, 0x01],
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let patch = client.revision_patch("openSUSE:Factory", "foo", 2).unwrap();
        assert_eq!(patch.rev, 2);
        assert_eq!(
            patch
                .files
                .iter()
                .map(|file| (file.filename.as_str(), file.status, file.binary))
                .collect::<Vec<_>>(),
            vec![
                ("foo-1.0.tar.gz", FilePatchStatus::Deleted, true),
                ("foo-1.1.tar.gz", FilePatchStatus::Added, true),
                ("foo.spec", FilePatchStatus::Modified, false),
            ]
        );
        let deleted = &patch.files[0];
        assert!(deleted.diff.is_empty());
        assert_eq!(
            deleted.md5.as_deref(),
            Some("11111111111111111111111111111111")
        );
        assert_eq!(deleted.size, Some(1234));
        let added = &patch.files[1];
        assert!(added.diff.is_empty());
        assert_eq!(
            added.md5.as_deref(),
            Some("22222222222222222222222222222222")
        );
        assert_eq!(added.size, Some(2345));
        let modified = &patch.files[2];
        assert!(!modified.binary);
        assert_eq!(modified.md5, None);
        assert_eq!(modified.size, None);
        assert!(modified.diff.contains("-Version: 1.0\n+Version: 1.1\n"));
    }

    #[test]
    fn revision_patch_modified_binary_file_lists_new_md5_and_size() {
        // Same tarball name, different contents: the revision lists
        // it binary with the new side's md5 and size. A second file
        // whose listing md5s differ only because the old side
        // carries none, but whose bytes are identical, is no change
        // at all.
        let rev1 = "<directory><entry name=\"foo.tar.gz\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"10\"/><entry name=\"same.bin\"/></directory>";
        let rev2 = "<directory><entry name=\"foo.tar.gz\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"20\"/><entry name=\"same.bin\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"4\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=1",
                rev1,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=2",
                rev2,
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.tar.gz?rev=1",
                &[0x00, 0xFF, 0x01],
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.tar.gz?rev=2",
                &[0x00, 0xFF, 0x02],
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/same.bin?rev=1",
                &[0xDE, 0xAD, 0xBE, 0xEF],
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/same.bin?rev=2",
                &[0xDE, 0xAD, 0xBE, 0xEF],
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let patch = client.revision_patch("openSUSE:Factory", "foo", 2).unwrap();
        assert_eq!(patch.files.len(), 1);
        let modified = &patch.files[0];
        assert_eq!(modified.filename, "foo.tar.gz");
        assert_eq!(modified.status, FilePatchStatus::Modified);
        assert!(modified.binary);
        assert!(modified.diff.is_empty());
        assert_eq!(
            modified.md5.as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(modified.size, Some(20));
    }

    #[test]
    fn revision_patch_transcodes_legacy_changes_instead_of_listing_binary() {
        // A `.changes` file with legacy-encoded bytes transcodes, as
        // `cat` does, instead of reading binary.
        let rev1 = "<directory><entry name=\"foo.changes\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>";
        let rev2 = "<directory><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=1",
                rev1,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=2",
                rev2,
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes?rev=1",
                b"first line\nth\xE9 na\xEFve r\xE9sum\xE9\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes?rev=2",
                b"first line\nth\xE9 na\xEFve r\xE9sum\xE9\nsecond\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let patch = client.revision_patch("openSUSE:Factory", "foo", 2).unwrap();
        assert_eq!(patch.files.len(), 1);
        let modified = &patch.files[0];
        assert_eq!(modified.filename, "foo.changes");
        assert_eq!(modified.status, FilePatchStatus::Modified);
        assert!(!modified.binary);
        assert!(modified.diff.contains("+second\n"));
        assert!(modified.diff.contains("th\u{00E9} na\u{00EF}ve"));
    }

    const PROJECT_META_FIXTURE: &str = "<project name=\"openSUSE:Factory\">\
        <title>Factory</title>\
        <description>The Factory project</description>\
        <url>https://example.com</url>\
        <scmsync>https://src.opensuse.org/pool/factory</scmsync>\
        <devel project=\"openSUSE:Factory:Devel\"/>\
        <person userid=\"Admin\" role=\"maintainer\"/>\
        <group groupid=\"factory-maintainers\" role=\"maintainer\"/>\
        <repository name=\"standard\">\
        <arch>x86_64</arch><arch>aarch64</arch>\
        <path project=\"openSUSE:Factory:ARM\" repository=\"standard\"/>\
        <path project=\"openSUSE:Factory\" repository=\"snapshot\"/>\
        </repository>\
        <repository name=\"images\"><arch>x86_64</arch></repository>\
        </project>";

    const PACKAGE_META_FIXTURE: &str = "<package name=\"foo\" project=\"openSUSE:Factory\">\
        <title>Foo package</title>\
        <description>A test package &amp; more</description>\
        <url>https://example.com/foo</url>\
        <scmsync>https://src.opensuse.org/pool/foo</scmsync>\
        <releasename>foo</releasename>\
        <devel project=\"devel:languages:python\" package=\"foo\"/>\
        <person userid=\"Admin\" role=\"maintainer\"/>\
        <person userid=\"scarabeus_iv\" role=\"bugowner\"/>\
        <group groupid=\"factory-maintainers\" role=\"maintainer\"/>\
        </package>";

    #[test]
    fn project_meta_parses_everything() {
        let meta = parse_project_meta(PROJECT_META_FIXTURE).unwrap();
        assert_eq!(meta.name, "openSUSE:Factory");
        assert_eq!(meta.title.as_deref(), Some("Factory"));
        assert_eq!(meta.description.as_deref(), Some("The Factory project"));
        assert_eq!(meta.url.as_deref(), Some("https://example.com"));
        assert_eq!(
            meta.scmsync.as_deref(),
            Some("https://src.opensuse.org/pool/factory")
        );
        assert_eq!(meta.devel.as_deref(), Some("openSUSE:Factory:Devel"));
        assert_eq!(
            meta.persons,
            vec![NamedRole {
                name: "Admin".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]
        );
        assert_eq!(
            meta.groups,
            vec![NamedRole {
                name: "factory-maintainers".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]
        );
        assert_eq!(
            meta.repositories,
            vec![
                Repository {
                    name: "standard".to_string(),
                    arch: vec!["x86_64".to_string(), "aarch64".to_string()],
                    paths: vec![
                        ("openSUSE:Factory:ARM".to_string(), "standard".to_string()),
                        ("openSUSE:Factory".to_string(), "snapshot".to_string()),
                    ],
                    rebuild: None,
                    block: None,
                    linkedbuild: None,
                    downloads: vec![],
                    release_targets: vec![],
                    hostsystem: vec![],
                },
                Repository {
                    name: "images".to_string(),
                    arch: vec!["x86_64".to_string()],
                    paths: vec![],
                    rebuild: None,
                    block: None,
                    linkedbuild: None,
                    downloads: vec![],
                    release_targets: vec![],
                    hostsystem: vec![],
                },
            ]
        );
    }

    #[test]
    fn project_meta_parses_kind_and_maintenance() {
        // Issue #967: the kind attribute and the <maintenance>
        // element round-trip through the typed meta — the server
        // renders the kind back for a non-standard project, and the
        // maintenance element for a project that maintains others.
        let meta = parse_project_meta(
            "<project name=\"openSUSE:Maintenance\" kind=\"maintenance\"><title>Maintenance</title><maintenance><maintains project=\"OBS:Maintained\"/><maintains project=\"OBS:Maintained:Update\"/></maintenance></project>",
        )
        .unwrap();
        assert_eq!(meta.kind.as_deref(), Some("maintenance"));
        assert_eq!(
            meta.maintenance,
            vec![
                "OBS:Maintained".to_string(),
                "OBS:Maintained:Update".to_string(),
            ]
        );
        // Absent reads as absent, and a blank kind the same.
        let plain = parse_project_meta("<project name=\"home:alice\"/>").unwrap();
        assert_eq!(plain.kind, None);
        assert!(plain.maintenance.is_empty());
        let blank = parse_project_meta("<project name=\"home:alice\" kind=\" \"/>").unwrap();
        assert_eq!(blank.kind, None);
        // A duplicate <maintenance> and a <maintains> without a
        // project fail closed, like a duplicate <devel>.
        let err = parse_project_meta(
            "<project name=\"home:alice\"><maintenance><maintains project=\"a\"/></maintenance><maintenance><maintains project=\"b\"/></maintenance></project>",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("duplicate <maintenance> in <project>"),
            "{}",
            err.context
        );
        let err = parse_project_meta(
            "<project name=\"home:alice\"><maintenance><maintains/></maintenance></project>",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("<maintains> without project"),
            "{}",
            err.context
        );
        // Text inside a <maintains> is rejected, like text inside a
        // <path>: the readers take its project attribute only, so
        // the text would vanish.
        let err = parse_project_meta(
            "<project name=\"home:alice\"><maintenance><maintains project=\"a\">stray</maintains></maintenance></project>",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("text in <maintains>"),
            "{}",
            err.context
        );
    }

    #[test]
    fn project_meta_rejects_a_whitespace_only_project_name() {
        assert!(parse_project_meta(
            "<project name=\" \"><repository name=\"standard\"><arch>x86_64</arch></repository></project>"
        )
        .is_err());
        // Entity-encoded whitespace is whitespace once read.
        assert!(parse_project_meta(
            "<project name=\"&#32;\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>"
        )
        .is_err());
    }

    #[test]
    fn project_meta_authenticated_reads_the_authenticated_endpoint() {
        // The authenticated project-meta read hits the plain
        // `/source/…/_meta` endpoint with the client's credentials
        // — the read a create-if-missing caller uses to tell a
        // hidden project apart from a missing one.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            "<project name=\"home:scarabeus_iv\"><title>Home</title></project>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let meta = client.project_meta("home:scarabeus_iv").unwrap();
        assert_eq!(meta.name, "home:scarabeus_iv");
        assert_eq!(meta.title.as_deref(), Some("Home"));
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta".to_string(),
                true
            )]
        );
    }

    #[test]
    fn project_meta_parses_the_full_repository_shape() {
        let meta = parse_project_meta(
            "<project name=\"home:scarabeus_iv\"><title>Old title</title><repository name=\"openSUSE_Tumbleweed\" rebuild=\"local\" block=\"never\" linkedbuild=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><archfilter>x86_64</archfilter><master url=\"https://master.example.com\" sslfingerprint=\"AB:CD\"/><pubkey>key-material</pubkey></download><download url=\"https://other.example.com\"/><releasetarget project=\"openSUSE:Leap:15.6\" repository=\"standard\" trigger=\"manual\"/><releasetarget project=\"openSUSE:Leap:15.5\" repository=\"ports\"/><hostsystem project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>",
        )
        .unwrap();
        assert_eq!(meta.repositories.len(), 1);
        assert_eq!(
            meta.repositories[0],
            Repository {
                name: "openSUSE_Tumbleweed".to_string(),
                arch: vec!["x86_64".to_string(), "aarch64".to_string()],
                paths: vec![("openSUSE:Factory".to_string(), "snapshot".to_string())],
                rebuild: Some("local".to_string()),
                block: Some("never".to_string()),
                linkedbuild: Some("all".to_string()),
                downloads: vec![
                    RepositoryDownload {
                        arch: Some("x86_64".to_string()),
                        url: "https://example.com".to_string(),
                        repotype: Some("rpmmd".to_string()),
                        archfilter: Some("x86_64".to_string()),
                        pubkey: Some("key-material".to_string()),
                        master: Some(DownloadMaster {
                            url: "https://master.example.com".to_string(),
                            sslfingerprint: Some("AB:CD".to_string()),
                        }),
                    },
                    RepositoryDownload {
                        arch: None,
                        url: "https://other.example.com".to_string(),
                        repotype: None,
                        archfilter: None,
                        pubkey: None,
                        master: None,
                    },
                ],
                release_targets: vec![
                    ReleaseTarget {
                        project: "openSUSE:Leap:15.6".to_string(),
                        repository: "standard".to_string(),
                        trigger: Some("manual".to_string()),
                    },
                    ReleaseTarget {
                        project: "openSUSE:Leap:15.5".to_string(),
                        repository: "ports".to_string(),
                        trigger: None,
                    },
                ],
                hostsystem: vec![("openSUSE:Factory".to_string(), "snapshot".to_string())],
            }
        );
    }

    #[test]
    fn project_meta_parses_a_download_url_containing_a_greater_than_sign() {
        // A `>` inside a quoted attribute value is legal XML and
        // must not truncate the open tag.
        let meta = parse_project_meta(
            "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com/?a=b>c\" repotype=\"rpmmd\"/></repository></project>",
        )
        .unwrap();
        assert_eq!(meta.repositories.len(), 1);
        assert_eq!(meta.repositories[0].downloads.len(), 1);
        assert_eq!(
            meta.repositories[0].downloads[0].url,
            "https://example.com/?a=b>c"
        );
    }

    #[test]
    fn project_meta_distinguishes_an_empty_url_from_a_missing_one() {
        let missing_download = "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" repotype=\"rpmmd\"/></repository></project>";
        let empty_download = "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"\" repotype=\"rpmmd\"/></repository></project>";
        assert!(
            parse_project_meta(missing_download)
                .unwrap_err()
                .context
                .contains("<download> without url")
        );
        assert!(
            parse_project_meta(empty_download)
                .unwrap_err()
                .context
                .contains("<download> with empty url")
        );
        let missing_master = "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><master sslfingerprint=\"AB:CD\"/></download></repository></project>";
        let empty_master = "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><master url=\"\" sslfingerprint=\"AB:CD\"/></download></repository></project>";
        assert!(
            parse_project_meta(missing_master)
                .unwrap_err()
                .context
                .contains("<master> without url")
        );
        assert!(
            parse_project_meta(empty_master)
                .unwrap_err()
                .context
                .contains("<master> with empty url")
        );
    }

    #[test]
    fn project_meta_rejects_duplicate_single_value_download_children() {
        // A second single-value child has no defined kept value, so
        // the response is rejected instead of read as the first
        // occurrence — the same refusal the meta write path makes, and
        // the same rejection as `parse_repositories`.
        let prefix = "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\">";
        let suffix = "</download></repository></project>";
        for (children, child) in [
            (
                "<master url=\"https://a.example.com\"/><master url=\"https://b.example.com\"/>",
                "master",
            ),
            (
                "<archfilter>x86_64</archfilter><archfilter>i586</archfilter>",
                "archfilter",
            ),
            ("<pubkey>aaa</pubkey><pubkey>bbb</pubkey>", "pubkey"),
        ] {
            let body = format!("{prefix}{children}{suffix}");
            let err = parse_project_meta(&body).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.context.contains("unexpected OBS project meta response"),
                "{body}: {}",
                err.context
            );
            assert!(
                err.context
                    .contains(&format!("duplicate <{child}> in <download>")),
                "{body}"
            );
        }
        // A duplicate is a duplicate even when the values agree, and
        // even when both are empty: the count, not the value, is what
        // has no defined reading.
        for children in [
            "<master url=\"https://a.example.com\"/><master url=\"https://a.example.com\"/>",
            "<archfilter>x86_64</archfilter><archfilter>x86_64</archfilter>",
            "<archfilter/><archfilter/>",
            "<pubkey>aaa</pubkey><pubkey>aaa</pubkey>",
            "<pubkey/><pubkey/>",
        ] {
            let body = format!("{prefix}{children}{suffix}");
            assert!(parse_project_meta(&body).is_err(), "{body}");
        }
        // An unterminated single-value child is an error, not an
        // absent value: the stray-text gate rejects the unclosed
        // child before the readers run, so the response fails here
        // instead of reading as absent.
        for (children, child) in [
            ("<archfilter>x86_64", "archfilter"),
            ("<pubkey>aaa", "pubkey"),
        ] {
            let body = format!("{prefix}{children}{suffix}");
            let err = parse_project_meta(&body).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.context
                    .contains(&format!("unterminated <{child}> in <download>")),
                "{body}: {}",
                err.context
            );
        }
        // One single-value child per download is still fine: the
        // duplicate check is per `<download>`, not per repository.
        let meta = parse_project_meta(
            "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://a.example.com\" repotype=\"rpmmd\"><master url=\"https://m-a.example.com\"/></download><download arch=\"x86_64\" url=\"https://b.example.com\" repotype=\"rpmmd\"><master url=\"https://m-b.example.com\"/></download></repository></project>",
        )
        .unwrap();
        assert_eq!(meta.repositories[0].downloads.len(), 2);
        assert_eq!(
            meta.repositories[0].downloads[0]
                .master
                .as_ref()
                .unwrap()
                .url,
            "https://m-a.example.com"
        );
        assert_eq!(
            meta.repositories[0].downloads[1]
                .master
                .as_ref()
                .unwrap()
                .url,
            "https://m-b.example.com"
        );
    }

    #[test]
    fn project_meta_download_siblings_unescape_and_read_empty_as_absent() {
        let body = "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com/?a=1&amp;b=2\" repotype=\"rpm&amp;md\"><archfilter>x86_64 &amp; aarch64</archfilter><pubkey>key &amp; more</pubkey><master url=\"https://master.example.com/?a=1&amp;b=2\" sslfingerprint=\"AB&amp;CD\"/></download></repository></project>";
        let meta = parse_project_meta(body).unwrap();
        let download = &meta.repositories[0].downloads[0];
        assert_eq!(download.url, "https://example.com/?a=1&b=2");
        assert_eq!(download.arch.as_deref(), Some("x86_64"));
        assert_eq!(download.repotype.as_deref(), Some("rpm&md"));
        assert_eq!(download.archfilter.as_deref(), Some("x86_64 & aarch64"));
        assert_eq!(download.pubkey.as_deref(), Some("key & more"));
        let master = download.master.as_ref().unwrap();
        assert_eq!(master.url, "https://master.example.com/?a=1&b=2");
        assert_eq!(master.sslfingerprint.as_deref(), Some("AB&CD"));
        // An empty optional value reads as absent, the same as in
        // build.rs: the model treats a blank optional value as unset
        // and rendering drops it.
        let empty = "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><download arch=\"\" url=\"https://example.com\" repotype=\"\"><archfilter></archfilter><pubkey>   </pubkey><master url=\"https://master.example.com\" sslfingerprint=\"\"/></download></repository></project>";
        let empty_meta = parse_project_meta(empty).unwrap();
        let empty_download = &empty_meta.repositories[0].downloads[0];
        assert_eq!(empty_download.arch, None);
        assert_eq!(empty_download.repotype, None);
        assert_eq!(empty_download.archfilter, None);
        assert_eq!(empty_download.pubkey, None);
        assert_eq!(empty_download.master.as_ref().unwrap().sslfingerprint, None);
        // Both project-meta parsers agree on the download: the
        // remote.rs parse and the build.rs parse read the same
        // fields the same way.
        let from_build = crate::obs::build::parse_repositories(body).unwrap();
        assert_eq!(from_build[0].downloads, meta.repositories[0].downloads);
    }

    #[test]
    fn package_meta_parses_everything() {
        let meta = parse_package_meta(PACKAGE_META_FIXTURE).unwrap();
        assert_eq!(meta.name, "foo");
        assert_eq!(meta.project, "openSUSE:Factory");
        assert_eq!(meta.title.as_deref(), Some("Foo package"));
        assert_eq!(meta.description.as_deref(), Some("A test package & more"));
        assert_eq!(meta.url.as_deref(), Some("https://example.com/foo"));
        assert_eq!(
            meta.scmsync.as_deref(),
            Some("https://src.opensuse.org/pool/foo")
        );
        assert_eq!(meta.releasename.as_deref(), Some("foo"));
        assert_eq!(
            meta.devel,
            Some(("devel:languages:python".to_string(), "foo".to_string()))
        );
        assert_eq!(
            meta.persons,
            vec![
                NamedRole {
                    name: "Admin".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                },
                NamedRole {
                    name: "scarabeus_iv".to_string(),
                    role: "bugowner".to_string(),
                    email: None,
                    realname: None,
                },
            ]
        );
        assert_eq!(
            meta.groups,
            vec![NamedRole {
                name: "factory-maintainers".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]
        );
    }

    #[test]
    fn package_meta_parses_build_flags() {
        let body = "<package name=\"foo\" project=\"openSUSE:Factory\">\
            <title>Foo package</title>\
            <build><disable repository=\"openSUSE_Leap_15.6\"/><enable repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\"/><disable/></build>\
            </package>";
        let meta = parse_package_meta(body).unwrap();
        assert_eq!(
            meta.build,
            vec![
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
                BuildFlag {
                    enabled: false,
                    repository: None,
                    arch: None,
                },
            ]
        );
    }

    #[test]
    fn package_meta_build_flags_accept_non_self_closing_and_empty_build() {
        let meta = parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=\"r\"></disable></build></package>",
        )
        .unwrap();
        assert_eq!(
            meta.build,
            vec![BuildFlag {
                enabled: false,
                repository: Some("r".to_string()),
                arch: None,
            }]
        );
        let meta =
            parse_package_meta("<package name=\"foo\" project=\"p\"><build/></package>").unwrap();
        assert!(meta.build.is_empty());
        // Single quotes and whitespace around `=` are accepted.
        let meta = parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository = 'r' arch = 'x86_64'></disable></build></package>",
        )
        .unwrap();
        assert_eq!(
            meta.build,
            vec![BuildFlag {
                enabled: false,
                repository: Some("r".to_string()),
                arch: Some("x86_64".to_string()),
            }]
        );
    }

    #[test]
    fn package_meta_rejects_malformed_build_flags() {
        // A duplicate <build> block.
        assert!(
            parse_package_meta(
                "<package name=\"foo\" project=\"p\"><build><disable/></build><build><disable/></build></package>"
            )
            .is_err()
        );
        // An unknown attribute on a flag.
        assert!(
            parse_package_meta(
                "<package name=\"foo\" project=\"p\"><build><disable repository=\"r\" package=\"foo\"/></build></package>"
            )
            .is_err()
        );
        // Stray text inside <build>.
        assert!(
            parse_package_meta(
                "<package name=\"foo\" project=\"p\"><build>text<disable/></build></package>"
            )
            .is_err()
        );
        // Text inside a flag.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable>text</disable></build></package>"
        )
        .is_err());
        // A modeled flag hidden in a comment inside <build>.
        assert!(
            parse_package_meta(
                "<package name=\"foo\" project=\"p\"><build><!--<disable/>--></build></package>"
            )
            .is_err()
        );
        // An unquoted attribute value on a flag.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=r/></build></package>"
        )
        .is_err());
        // An unquoted attribute value on a flag, slash as the value.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=/></build></package>"
        )
        .is_err());
        // A <build> block hidden in a comment at package level.
        assert!(
            parse_package_meta(
                "<package name=\"foo\" project=\"p\"><!--<build><disable/></build>--></package>"
            )
            .is_err()
        );
        // A <build> block nested inside an unmodeled child.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><lock><build><disable/></build></lock></package>"
        )
        .is_err());
        // A duplicate attribute, blank first then valid: the scoped
        // value must not read as a global flag.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=\"\" repository=\"r\"/></build></package>"
        )
        .is_err());
        // A lone blank value on a flag: it reads as absent in
        // `tag_attr`, so the scoped flag would read as a global one.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=\"\"/></build></package>"
        )
        .is_err());
        assert!(
            parse_package_meta(
                "<package name=\"foo\" project=\"p\"><build><disable arch=\"\"/></build></package>"
            )
            .is_err()
        );
        // A whitespace-only value, and an entity-encoded one, are
        // blank the same way.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=\" \"/></build></package>"
        )
        .is_err());
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=\"&#32;\"/></build></package>"
        )
        .is_err());
        // A duplicate attribute, valid twice.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=\"a\" repository=\"b\"/></build></package>"
        )
        .is_err());
        // A missing separator between attributes: the second
        // attribute must not read as absent.
        assert!(parse_package_meta(
            "<package name=\"foo\" project=\"p\"><build><disable repository=\"r\"arch=\"x86_64\"/></build></package>"
        )
        .is_err());
        // A bare attribute name with no value.
        assert!(
            parse_package_meta(
                "<package name=\"foo\" project=\"p\"><build><disable repository></build></package>"
            )
            .is_err()
        );
        // A meta without <build> reads as no flags.
        let meta =
            parse_package_meta("<package name=\"foo\" project=\"p\"><title>Foo</title></package>")
                .unwrap();
        assert!(meta.build.is_empty());
    }

    #[test]
    fn meta_parses_minimal_documents() {
        let meta = parse_project_meta("<project name=\"home:Admin\"/>").unwrap();
        assert_eq!(meta.name, "home:Admin");
        assert_eq!(meta.title, None);
        assert!(meta.repositories.is_empty());
        let meta = parse_package_meta(
            "<package name=\"foo\" project=\"home:Admin\"><title>Foo</title></package>",
        )
        .unwrap();
        assert_eq!(meta.name, "foo");
        assert_eq!(meta.project, "home:Admin");
        assert_eq!(meta.title.as_deref(), Some("Foo"));
        assert_eq!(meta.devel, None);
    }

    #[test]
    fn meta_rejects_malformed_bodies() {
        assert!(parse_project_meta("").is_err());
        assert!(parse_project_meta("<package name=\"foo\" project=\"p\"/>").is_err());
        assert!(parse_project_meta("<projects name=\"p\"></projects>").is_err());
        assert!(parse_project_meta("<project></project>").is_err());
        assert!(parse_project_meta("<project name=\"p\">").is_err());
        assert!(parse_package_meta("").is_err());
        assert!(parse_package_meta("<project name=\"p\"/>").is_err());
        assert!(parse_package_meta("<package name=\"foo\"></package>").is_err());
        assert!(parse_package_meta("<package name=\"foo\" project=\"p\">").is_err());
    }

    #[test]
    fn project_meta_reads_the_meta() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            PROJECT_META_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let meta = client.project_meta("openSUSE:Factory").unwrap();
        assert_eq!(meta.name, "openSUSE:Factory");
        assert_eq!(meta.repositories.len(), 2);
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta".to_string(),
                true
            )]
        );
    }

    #[test]
    fn package_meta_reads_the_meta() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            PACKAGE_META_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let meta = client.package_meta("openSUSE:Factory", "foo").unwrap();
        assert_eq!(meta.name, "foo");
        assert_eq!(meta.project, "openSUSE:Factory");
        assert_eq!(meta.persons.len(), 2);
    }

    #[test]
    fn package_meta_authenticated_reads_the_authenticated_endpoint() {
        // The authenticated package-meta read hits the plain
        // `/source/…/_meta` endpoint with the client's credentials
        // — the read a write-path caller, the forward's devel check,
        // and the filing-path Factory check use to tell a hidden
        // package apart from a missing one.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            PACKAGE_META_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let meta = client.package_meta("openSUSE:Factory", "foo").unwrap();
        assert_eq!(meta.name, "foo");
        assert_eq!(meta.project, "openSUSE:Factory");
        assert_eq!(meta.persons.len(), 2);
        assert_eq!(
            meta.devel,
            Some(("devel:languages:python".to_string(), "foo".to_string()))
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )]
        );
    }

    #[test]
    fn package_meta_authenticated_refuses_without_credentials() {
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
    fn project_meta_authenticated_refuses_without_credentials() {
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
    fn meta_reads_reject_bad_names() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.project_meta("openSUSE:Factory/x").is_err());
        assert!(client.package_meta("openSUSE:Factory", "foo/bar").is_err());
        assert!(http.get_calls().is_empty());
    }

    const PACKAGE_SEARCH_FIXTURE: &str = "<collection matches=\"2\">\
        <package name=\"foo\" project=\"openSUSE:Factory\">\
        <title>Foo package</title><description>A test package</description>\
        </package>\
        <package name=\"foobar\" project=\"devel:languages:python\"/>\
        </collection>";

    const PROJECT_SEARCH_FIXTURE: &str = "<collection matches=\"1\">\
        <project name=\"devel:languages:python\">\
        <title>Python</title><description>Python packages</description>\
        </project>\
        </collection>";

    #[test]
    fn package_search_parses_matches() {
        let matches = parse_package_search(PACKAGE_SEARCH_FIXTURE).unwrap();
        assert_eq!(
            matches,
            vec![
                PackageMatch {
                    name: "foo".to_string(),
                    project: "openSUSE:Factory".to_string(),
                    title: Some("Foo package".to_string()),
                    description: Some("A test package".to_string()),
                },
                PackageMatch {
                    name: "foobar".to_string(),
                    project: "devel:languages:python".to_string(),
                    title: None,
                    description: None,
                },
            ]
        );
    }

    #[test]
    fn project_search_parses_matches() {
        let matches = parse_project_search(PROJECT_SEARCH_FIXTURE).unwrap();
        assert_eq!(
            matches,
            vec![ProjectMatch {
                name: "devel:languages:python".to_string(),
                title: Some("Python".to_string()),
                description: Some("Python packages".to_string()),
            }]
        );
    }

    #[test]
    fn search_parsers_strip_terminal_controls_from_titles() {
        // Titles are maintainer text: escape sequences, bells, and
        // bidirectional marks are stripped at the parse, so no
        // downstream surface can print them. Descriptions stay
        // verbatim — they are JSON-only, never rendered.
        let matches = parse_package_search(
            "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"><title>Fo\u{1b}[2Jo package</title><description>A test package</description></package></collection>",
        )
        .unwrap();
        assert_eq!(matches[0].title.as_deref(), Some("Foo package"));
        assert_eq!(matches[0].description.as_deref(), Some("A test package"));
        let matches = parse_project_search(
            "<collection matches=\"1\"><project name=\"devel:languages:python\"><title>Py\u{7}thon\u{202e}</title><description>Python packages</description></project></collection>",
        )
        .unwrap();
        assert_eq!(matches[0].title.as_deref(), Some("Python"));
    }

    #[test]
    fn search_parsers_are_fail_closed() {
        // Not a collection, or no matches count: None.
        assert_eq!(parse_package_search(""), None);
        assert_eq!(parse_package_search("<directory></directory>"), None);
        assert_eq!(
            parse_package_search("<collection><package name=\"x\" project=\"y\"/></collection>"),
            None
        );
        assert_eq!(parse_project_search(""), None);
        // An empty collection (with its count) reads as an empty list.
        assert_eq!(
            parse_package_search("<collection matches=\"0\"></collection>"),
            Some(vec![])
        );
        assert_eq!(
            parse_project_search("<collection matches=\"0\"></collection>"),
            Some(vec![])
        );
        // The count says there are matches but none parsed: None.
        assert_eq!(
            parse_package_search("<collection matches=\"2\"></collection>"),
            None
        );
        assert_eq!(
            parse_project_search("<collection matches=\"1\"></collection>"),
            None
        );
        // An element without its name is skipped, not an error.
        assert_eq!(
            parse_package_search(
                "<collection matches=\"2\"><package project=\"y\"/><package name=\"x\" project=\"y\"/></collection>"
            ),
            Some(vec![PackageMatch {
                name: "x".to_string(),
                project: "y".to_string(),
                title: None,
                description: None,
            }])
        );
    }

    #[test]
    fn search_packages_sends_the_substring_match_authed() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27foo%27%29%20or%20contains%28title%2C%27foo%27%29%20or%20contains%28description%2C%27foo%27%29",
            PACKAGE_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client.search_packages("foo").unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
        // The search carries credentials.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27foo%27%29%20or%20contains%28title%2C%27foo%27%29%20or%20contains%28description%2C%27foo%27%29"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn group_list_reads_the_directory_of_group_names() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/group",
            "<directory count=\"2\">\
            <entry name=\"factory-maintainers\"/>\
            <entry name=\"python-maintainers\"/>\
            </directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.group_list().unwrap(),
            vec![
                "factory-maintainers".to_string(),
                "python-maintainers".to_string()
            ]
        );
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/group".to_string(), true)]
        );
    }

    #[test]
    fn search_packages_by_person_or_groups_paginates_a_full_first_page() {
        let match_expr = "person/@userid='alice'";
        let first_url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let second_url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "1000")],
        );
        let mut first_page = String::from("<collection matches=\"1001\">");
        for i in 0..1000 {
            first_page.push_str(&format!(
                "<package name=\"p{i}\" project=\"home:alice\"><title>t{i}</title></package>"
            ));
        }
        first_page.push_str("</collection>");
        let second_page = "<collection matches=\"1001\">\
            <package name=\"p1000\" project=\"home:alice\"><title>t1000</title></package>\
            </collection>";
        let http = FakeHttp::new()
            .with_get(&first_url, &first_page)
            .with_get(&second_url, second_page);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_person_or_groups("alice", &[])
            .unwrap();
        assert_eq!(matches.len(), 1001);
        assert_eq!(matches[0].name, "p0");
        assert_eq!(matches[1000].name, "p1000");
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn search_packages_by_person_or_groups_exact_page_boundary_reads_the_empty_trailing_page() {
        // Same page-boundary rule as the project form: the page
        // at offset 1000 over 1000 matches holds zero rows, and
        // that is an empty page, not a malformed response.
        let match_expr = "person/@userid='alice'";
        let first_url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let second_url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "1000")],
        );
        let mut first_page = String::from("<collection matches=\"1000\">");
        for i in 0..1000 {
            first_page.push_str(&format!(
                "<package name=\"p{i}\" project=\"home:alice\"><title>t{i}</title></package>"
            ));
        }
        first_page.push_str("</collection>");
        let http = FakeHttp::new()
            .with_get(&first_url, &first_page)
            .with_get(&second_url, "<collection matches=\"1000\"/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_person_or_groups("alice", &[])
            .unwrap();
        assert_eq!(matches.len(), 1000);
        assert_eq!(matches[0].name, "p0");
        assert_eq!(matches[999].name, "p999");
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn search_packages_by_person_or_groups_zero_rows_below_the_total_is_an_error() {
        // Below the total, zero rows are genuinely suspicious and
        // still fail the list.
        let match_expr = "person/@userid='alice'";
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let http = FakeHttp::new().with_get(&url, "<collection matches=\"1001\"/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_packages_by_person_or_groups("alice", &[])
            .expect_err("zero rows below the total fail the list");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn search_projects_by_person_or_groups_sends_the_or_match() {
        let match_expr = "person/@userid='alice' or group/@groupid='factory-maintainers'";
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "project"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let http = FakeHttp::new().with_get(&url, PROJECT_SEARCH_FIXTURE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_projects_by_person_or_groups("alice", &["factory-maintainers".to_string()])
            .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "devel:languages:python");
        assert_eq!(http.get_calls(), vec![(url, true)]);
    }

    #[test]
    fn search_packages_by_person_or_groups_with_no_groups_matches_the_person_only() {
        let match_expr = "person/@userid='alice'";
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let http = FakeHttp::new().with_get(&url, PACKAGE_SEARCH_FIXTURE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_person_or_groups("alice", &[])
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
        assert_eq!(http.get_calls(), vec![(url, true)]);
    }

    #[test]
    fn search_projects_by_person_or_groups_paginates_a_full_first_page() {
        let match_expr = "person/@userid='alice'";
        let first_url = build_url(
            "https://api.opensuse.org",
            &["search", "project"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let second_url = build_url(
            "https://api.opensuse.org",
            &["search", "project"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "1000")],
        );
        let mut first_page = String::from("<collection matches=\"1001\">");
        for i in 0..1000 {
            first_page.push_str(&format!(
                "<project name=\"p{i}\"><title>t{i}</title></project>"
            ));
        }
        first_page.push_str("</collection>");
        let second_page = "<collection matches=\"1001\">\
            <project name=\"p1000\"><title>t1000</title></project>\
            </collection>";
        let http = FakeHttp::new()
            .with_get(&first_url, &first_page)
            .with_get(&second_url, second_page);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_projects_by_person_or_groups("alice", &[])
            .unwrap();
        assert_eq!(matches.len(), 1001);
        assert_eq!(matches[0].name, "p0");
        assert_eq!(matches[1000].name, "p1000");
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn search_projects_by_person_or_groups_exact_page_boundary_reads_the_empty_trailing_page() {
        // A total landing exactly on a page boundary costs one
        // empty trailing read: the page at offset 1000 over 1000
        // matches holds zero rows, and that is an empty page, not
        // a malformed response — the list_scmsync_projects
        // past-end rule.
        let match_expr = "person/@userid='alice'";
        let first_url = build_url(
            "https://api.opensuse.org",
            &["search", "project"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let second_url = build_url(
            "https://api.opensuse.org",
            &["search", "project"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "1000")],
        );
        let mut first_page = String::from("<collection matches=\"1000\">");
        for i in 0..1000 {
            first_page.push_str(&format!(
                "<project name=\"p{i}\"><title>t{i}</title></project>"
            ));
        }
        first_page.push_str("</collection>");
        let http = FakeHttp::new()
            .with_get(&first_url, &first_page)
            .with_get(&second_url, "<collection matches=\"1000\"/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_projects_by_person_or_groups("alice", &[])
            .unwrap();
        assert_eq!(matches.len(), 1000);
        assert_eq!(matches[0].name, "p0");
        assert_eq!(matches[999].name, "p999");
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn search_projects_by_person_or_groups_zero_rows_below_the_total_is_an_error() {
        // The past-end rule's other half: below the total, zero
        // rows are genuinely suspicious and still fail the list.
        let match_expr = "person/@userid='alice'";
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "project"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let http = FakeHttp::new().with_get(&url, "<collection matches=\"1001\"/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_projects_by_person_or_groups("alice", &[])
            .expect_err("zero rows below the total fail the list");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn search_packages_by_scmsync_sends_the_scmsync_match_authed() {
        let match_expr = "starts-with(scmsync,'https://src.opensuse.org/pool/systemd')";
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new().with_get(&url, PACKAGE_SEARCH_FIXTURE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_scmsync("https://src.opensuse.org/pool/systemd")
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
        // The search carries credentials.
        assert_eq!(http.get_calls(), vec![(url, true)]);
    }

    #[test]
    fn search_packages_by_scmsync_normalises_the_prefix_like_the_parser() {
        // A spelling the parser accepts — `git+`, userinfo, the
        // default port, a trailing `.git` — sends the normalised
        // prefix: the stored scmsync URL is found instead of
        // resolving to Skipped after the merge.
        let match_expr = "starts-with(scmsync,'https://src.opensuse.org/pool/systemd')";
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new().with_get(&url, PACKAGE_SEARCH_FIXTURE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_scmsync("git+https://user@src.opensuse.org:443/pool/systemd.git")
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(http.get_calls(), vec![(url, true)]);
    }

    #[test]
    fn search_packages_by_name_sends_the_exact_name_match_authed() {
        let match_expr = "@name='libstrophe'";
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new().with_get(&url, PACKAGE_SEARCH_FIXTURE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client.search_packages_by_name("libstrophe").unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
        // The search carries credentials.
        assert_eq!(http.get_calls(), vec![(url, true)]);
    }

    #[test]
    fn search_packages_by_name_error_redacts_credentialed_name() {
        // The unexpected-response error echoes the searched name:
        // a URL-shaped name must not carry its credential into
        // the error, like the neighbouring search sites.
        let name = "https://user:MARKER@github.com/openSUSE/";
        let match_expr = format!("@name='{name}'");
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", &match_expr)],
        );
        let http = FakeHttp::new().with_get(&url, "not a collection");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.search_packages_by_name(name).unwrap_err();
        assert!(!err.context.contains("MARKER"), "{}", err.context);
        assert!(!format!("{err:?}").contains("MARKER"), "{err:?}");
        assert!(
            err.context
                .contains("unexpected OBS package search response for name"),
            "{}",
            err.context
        );
    }

    #[test]
    fn scmsync_from_obsinfo_absent_is_none() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_scmsync_with_obsinfo(None, "openSUSE:Factory", "libstrophe")
                .unwrap(),
            None
        );
    }

    #[test]
    fn scmsync_from_obsinfo_malformed_fails_closed() {
        // A present file without a usable url/revision is a
        // server error, never "not git-backed": callers must not
        // classify a git-backed package as plain and skip checks.
        for body in [
            "mtime: 1774534342\nurl: https://src.opensuse.org/xmpp/libstrophe\n",
            "mtime: 1774534342\nurl: https://src.opensuse.org/xmpp/libstrophe\nrevision: \n",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\n",
        ] {
            let http = FakeHttp::new().with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                body,
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .package_scmsync_with_obsinfo(None, "openSUSE:Factory", "libstrophe")
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.to_string()
                    .contains("without a usable url and revision"),
                "refusal names the malformed record: {err}"
            );
        }
    }

    #[test]
    fn package_scmsync_with_obsinfo_reads_authenticated() {
        // The entry point reads through the client's credentials:
        // with them the obsinfo read goes out authenticated;
        // without them the call fails closed before any read.
        let body = "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/xmpp/libstrophe\nrevision: main\n";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
            body,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_scmsync_with_obsinfo(None, "openSUSE:Factory", "libstrophe")
                .unwrap(),
            Some((
                "https://src.opensuse.org/xmpp/libstrophe#main".to_string(),
                Some(body.to_string())
            ))
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo"
                    .to_string(),
                true
            )]
        );
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
            body,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_scmsync_with_obsinfo(None, "openSUSE:Factory", "libstrophe")
                .unwrap(),
            Some((
                "https://src.opensuse.org/xmpp/libstrophe#main".to_string(),
                Some(body.to_string())
            ))
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn search_projects_sends_the_substring_match_authed() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project?match=contains%28%40name%2C%27python%27%29%20or%20contains%28title%2C%27python%27%29%20or%20contains%28description%2C%27python%27%29",
            PROJECT_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client.search_projects("python").unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "devel:languages:python");
    }

    #[test]
    fn search_projects_by_person_sends_the_person_match_authed() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27scarabeus_iv%27",
            PROJECT_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client.search_projects_by_person("scarabeus_iv").unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "devel:languages:python");
    }

    #[test]
    fn person_or_groups_match_renders_a_quoted_userid_as_concat() {
        // A server-valid login carrying a quote is checked, not
        // refused: the literal builder owns quoting, so the quote
        // renders as concat() and cannot break out of the string.
        // The injection-shaped string renders the same way: it is
        // a literal login, never a break out.
        assert_eq!(
            person_or_groups_match("o'brien", &[]).unwrap(),
            "person/@userid=concat('o', \"'\", 'brien')"
        );
        assert_eq!(
            person_or_groups_match("x' or '1'='1", &[]).unwrap(),
            "person/@userid=concat('x', \"'\", ' or ', \"'\", '1', \"'\", '=', \"'\", '1')"
        );
        assert_eq!(
            person_or_groups_match("o'brien", &["editors".to_string()]).unwrap(),
            "person/@userid=concat('o', \"'\", 'brien') or group/@groupid='editors'"
        );
        assert!(person_or_groups_match("", &[]).is_err());
    }

    #[test]
    fn search_projects_by_person_accepts_a_quoted_userid() {
        // A server-valid login carrying a quote is checked, not
        // refused: the quote renders as concat(), so the search
        // runs. An empty login still fails before any read.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project?match=person%2F%40userid%3Dconcat%28%27o%27%2C%20%22%27%22%2C%20%27brien%27%29",
            PROJECT_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.search_projects_by_person("").is_err());
        let matches = client.search_projects_by_person("o'brien").unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "devel:languages:python");
    }

    #[test]
    fn search_projects_by_person_requires_credentials() {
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
    fn search_packages_by_person_sends_the_person_match_authed() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27scarabeus_iv%27",
            PACKAGE_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client.search_packages_by_person("scarabeus_iv").unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
        // The search carries credentials.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27scarabeus_iv%27"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn search_packages_by_person_accepts_a_quoted_userid() {
        // A server-valid login carrying a quote is checked, not
        // refused: the quote renders as concat(), so the search
        // runs. An empty login still fails before any read.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/package?match=person%2F%40userid%3Dconcat%28%27o%27%2C%20%22%27%22%2C%20%27brien%27%29",
            PACKAGE_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.search_packages_by_person("").is_err());
        let matches = client.search_packages_by_person("o'brien").unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
    }

    #[test]
    fn search_published_binaries_returns_the_published_entries() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"2\"><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"i586\"/><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"x86_64\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let binaries = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap();
        assert_eq!(
            binaries,
            vec![
                PublishedBinary {
                    name: "alts".to_string(),
                    project: "openSUSE:Factory".to_string(),
                    repository: "standard".to_string(),
                    arch: "i586".to_string(),
                },
                PublishedBinary {
                    name: "alts".to_string(),
                    project: "openSUSE:Factory".to_string(),
                    repository: "standard".to_string(),
                    arch: "x86_64".to_string(),
                },
            ]
        );
    }

    #[test]
    fn search_published_binaries_empty_collection_is_an_empty_list() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27nosuchpkg%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"0\"></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let binaries = client
            .search_published_binaries("openSUSE:Factory", "standard", "nosuchpkg")
            .unwrap();
        assert!(binaries.is_empty());
    }

    #[test]
    fn search_published_binaries_malformed_collection_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<directory name=\"openSUSE:Factory\"></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn search_published_binaries_count_without_rows_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"1\"></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn search_published_binaries_mixed_valid_and_malformed_with_installable_row_returns_the_rows() {
        // One row parses (an installable x86_64 binary) and one is
        // malformed (no arch): the response is incomplete, but the
        // parsed rows confirm an installable binary, so the lookup
        // is settled and the rows are returned.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"2\"><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"x86_64\"/><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let binaries = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap();
        assert_eq!(
            binaries,
            vec![PublishedBinary {
                name: "alts".to_string(),
                project: "openSUSE:Factory".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
            }]
        );
    }

    #[test]
    fn search_published_binaries_mixed_valid_and_malformed_without_installable_row_is_an_error() {
        // One row parses (a `src` entry) and one is malformed (no
        // arch): the response is incomplete and confirms no
        // installable binary, so the lookup fails instead of
        // reporting absence.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"2\"><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"src\"/><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("incomplete"),
            "an incomplete response without an installable binary fails as incomplete: {}",
            err.context
        );
    }

    #[test]
    fn search_published_binaries_limited_response_without_installable_row_is_an_error() {
        // The server truncated the result set (`limited`) and the
        // one returned row is a `src` entry: the response is
        // incomplete and confirms no installable binary, so the
        // lookup fails instead of reporting absence.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"1\" limited=\"true\"><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"src\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("incomplete"),
            "a limited response without an installable binary fails as incomplete: {}",
            err.context
        );
    }

    #[test]
    fn search_published_binaries_limited_numeric_form_without_installable_row_is_an_error() {
        // The server truncated the result set with the numeric
        // `limited="1"` form and the one returned row is a `src`
        // entry: the response is incomplete and confirms no
        // installable binary, so the lookup fails instead of
        // reporting absence.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"1\" limited=\"1\"><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"src\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("incomplete"),
            "a limited response without an installable binary fails as incomplete: {}",
            err.context
        );
    }

    #[test]
    fn search_published_binaries_limited_response_with_installable_row_returns_the_rows() {
        // The server truncated the result set (`limited`), but the
        // returned row is an installable x86_64 binary: the lookup
        // is settled and the rows are returned.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"1\" limited=\"true\"><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"x86_64\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let binaries = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap();
        assert_eq!(
            binaries,
            vec![PublishedBinary {
                name: "alts".to_string(),
                project: "openSUSE:Factory".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
            }]
        );
    }

    #[test]
    fn search_published_binaries_mismatched_count_without_installable_row_is_an_error() {
        // The advertised count says two rows match but only one row
        // arrives, a `src` entry, and the collection carries no
        // `limited` flag: the shortfall alone marks the response
        // incomplete, so the lookup fails instead of reporting
        // absence.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"2\"><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"src\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("incomplete"),
            "a short response without an installable binary fails as incomplete: {}",
            err.context
        );
    }

    #[test]
    fn search_published_binaries_mismatched_count_with_installable_row_returns_the_rows() {
        // The advertised count says two rows match but only one row
        // arrives, an installable x86_64 binary: the response is
        // incomplete, but the parsed rows confirm an installable
        // binary, so the lookup is settled and the rows are returned.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27alts%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"2\"><binary name=\"alts\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"x86_64\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let binaries = client
            .search_published_binaries("openSUSE:Factory", "standard", "alts")
            .unwrap();
        assert_eq!(
            binaries,
            vec![PublishedBinary {
                name: "alts".to_string(),
                project: "openSUSE:Factory".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
            }]
        );
    }

    #[test]
    fn search_published_binaries_requires_credentials() {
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
    fn search_packages_by_person_requires_credentials() {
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
    fn search_packages_by_devel_project_sends_the_devel_match_authed() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Alanguages%3Apython%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "bar devel:tools\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_project("devel:languages:python", None)
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Alanguages%3Apython%27"
                        .to_string(),
                    true
                ),
                (
                    crate::obs::devel_packages::DEVEL_PACKAGES_URL.to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn search_packages_by_devel_project_with_term_combines_the_substring_match() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=%28contains%28%40name%2C%27foo%27%29%20or%20contains%28title%2C%27foo%27%29%20or%20contains%28description%2C%27foo%27%29%29%20and%20devel%2F%40project%3D%27devel%3Alanguages%3Apython%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "bar devel:tools\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_project("devel:languages:python", Some("foo"))
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
    }

    #[test]
    fn search_packages_by_devel_project_unions_the_git_index() {
        // The OBS search cannot see git-backed devel packages:
        // they carry no `<devel>` in their meta. The git index
        // entries for the devel project are unioned in as
        // Factory packages with no title or description, after
        // the OBS results.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "hwdata devel:openSUSE:Factory\ncppi devel:openSUSE:Factory\nbar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_project("devel:openSUSE:Factory", None)
            .unwrap();
        assert_eq!(matches.len(), 4);
        assert_eq!(matches[0].name, "foo");
        assert_eq!(matches[1].name, "foobar");
        // The unioned entries follow the OBS results in name
        // order, not the file's order or the map's iteration
        // order: the file lists hwdata first, the listing reads
        // cppi first.
        assert_eq!(matches[2].name, "cppi");
        assert_eq!(matches[3].name, "hwdata");
        for m in &matches[2..] {
            assert_eq!(m.project, "openSUSE:Factory");
            assert_eq!(m.title, None);
            assert_eq!(m.description, None);
        }
    }

    #[test]
    fn search_packages_by_devel_project_git_index_entry_duplicates_are_not_listed_twice() {
        // The search already returns the Factory package: the
        // file entry for the same package is not listed twice.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:openSUSE:Factory\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_project("devel:openSUSE:Factory", None)
            .unwrap();
        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn search_packages_by_devel_project_git_index_term_filters_by_name() {
        // A term filters the file entries by package name: the
        // file carries no title or description to match on.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=%28contains%28%40name%2C%27hw%27%29%20or%20contains%28title%2C%27hw%27%29%20or%20contains%28description%2C%27hw%27%29%29%20and%20devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "hwdata devel:openSUSE:Factory\ncppi devel:openSUSE:Factory\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_project("devel:openSUSE:Factory", Some("hw"))
            .unwrap();
        assert_eq!(matches.len(), 3);
        assert_eq!(matches[2].name, "hwdata");
    }

    #[test]
    fn search_packages_by_devel_project_git_index_failure_is_error() {
        // A file fetch failure is an error, never a silently
        // partial list: the search results alone do not answer.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27",
            PACKAGE_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_packages_by_devel_project("devel:openSUSE:Factory", None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn search_packages_by_devel_project_rejects_a_bad_project_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.search_packages_by_devel_project("", None).is_err());
        assert!(
            client
                .search_packages_by_devel_project("foo/bar", None)
                .is_err()
        );
        assert!(
            client
                .search_packages_by_devel_project("devel:languages:python", Some("x' or '1'='1"))
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn search_packages_by_devel_project_rejects_an_empty_term_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .search_packages_by_devel_project("devel:languages:python", Some(""))
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn search_packages_by_devel_project_requires_credentials() {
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
    fn search_packages_by_devel_package_sends_the_devel_match_authed() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20devel%2F%40package%3D%27foo%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_package("devel:languages:python", "foo")
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "foo");
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20devel%2F%40package%3D%27foo%27"
                        .to_string(),
                    true
                ),
                (
                    crate::obs::devel_packages::DEVEL_PACKAGES_URL.to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn search_packages_by_devel_package_unions_the_git_index() {
        // The OBS search cannot see git-backed devel packages:
        // they carry no `<devel>` in their meta. The git index
        // entries for this devel package are unioned in as
        // Factory packages with no title or description, after
        // the OBS results. An entry for another package in the
        // same devel project is not a dependent of this one,
        // and neither is an entry for another project.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27%20and%20devel%2F%40package%3D%27hwdata%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "hwdata devel:openSUSE:Factory\ncppi devel:openSUSE:Factory\nbar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_package("devel:openSUSE:Factory", "hwdata")
            .unwrap();
        assert_eq!(matches.len(), 3);
        assert_eq!(matches[0].name, "foo");
        assert_eq!(matches[1].name, "foobar");
        assert_eq!(matches[2].name, "hwdata");
        assert_eq!(matches[2].project, "openSUSE:Factory");
        assert_eq!(matches[2].title, None);
        assert_eq!(matches[2].description, None);
    }

    #[test]
    fn search_packages_by_devel_package_git_index_entry_duplicates_are_not_listed_twice() {
        // The search already returns the Factory package: the
        // file entry for the same package is not listed twice.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27%20and%20devel%2F%40package%3D%27foo%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:openSUSE:Factory\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_package("devel:openSUSE:Factory", "foo")
            .unwrap();
        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn search_packages_by_devel_package_git_index_entry_for_another_package_is_not_a_dependent() {
        // The file keys the devel package by the Factory
        // package's own name: an entry for another package in
        // the same devel project is not this package's
        // dependent, so it is not unioned in.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27%20and%20devel%2F%40package%3D%27bar%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "hwdata devel:openSUSE:Factory\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let matches = client
            .search_packages_by_devel_package("devel:openSUSE:Factory", "bar")
            .unwrap();
        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn search_packages_by_devel_package_git_index_failure_is_error() {
        // A file fetch failure is an error, never a silently
        // partial list: the search results alone do not answer.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27%20and%20devel%2F%40package%3D%27hwdata%27",
            PACKAGE_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .search_packages_by_devel_package("devel:openSUSE:Factory", "hwdata")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn search_packages_by_devel_package_rejects_bad_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.search_packages_by_devel_package("", "foo").is_err());
        assert!(
            client
                .search_packages_by_devel_package("devel:languages:python", "foo/bar")
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn search_packages_by_devel_package_requires_credentials() {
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
    fn devel_packages_keeps_only_the_factory_matches() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Alanguages%3Apython%27",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_packages("devel:languages:python").unwrap(),
            vec!["foo".to_string()]
        );
    }

    #[test]
    fn devel_packages_sorts_and_dedups_names() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Alanguages%3Apython%27",
                "<collection matches=\"3\">\
        <package name=\"zeta\" project=\"openSUSE:Factory\"/>\
        <package name=\"alpha\" project=\"openSUSE:Factory\"/>\
        <package name=\"alpha\" project=\"openSUSE:Factory\"/>\
        </collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_packages("devel:languages:python").unwrap(),
            vec!["alpha".to_string(), "zeta".to_string()]
        );
    }

    #[test]
    fn devel_packages_includes_git_index_entries() {
        // The search alone lists nothing for devel:openSUSE:Factory,
        // but the git index maps two packages there: both are
        // listed, sorted with the search results.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3AopenSUSE%3AFactory%27",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "hwdata devel:openSUSE:Factory\ncppi devel:openSUSE:Factory\nbar devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_packages("devel:openSUSE:Factory").unwrap(),
            vec!["cppi".to_string(), "hwdata".to_string()]
        );
    }

    #[test]
    fn count_scmsync_projects_returns_the_matches_count() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=1",
            "<collection matches=\"3\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .count_scmsync_projects("https://github.com/openSUSE/")
                .unwrap(),
            3
        );
    }

    #[test]
    fn count_scmsync_projects_rejects_a_quoted_prefix_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.count_scmsync_projects("").is_err());
        assert!(client.count_scmsync_projects("x' or '1'='1").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn count_scmsync_projects_requires_credentials() {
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
    fn search_term_with_userinfo_never_echoes_the_credential() {
        // A search term can be a URL prefix carrying userinfo; the
        // quote refusal must not carry the credential with it.
        let err = validate_search_term("https://user:s3cret-pw@github.com/openSUSE/'").unwrap_err();
        assert!(!err.context.contains("s3cret-pw"), "{}", err.context);
        assert!(err.context.contains("github.com"), "{}", err.context);
    }

    #[test]
    fn search_term_backslash_refusal_never_echoes_the_credential() {
        // The backslash refusal is the adjacent branch to the quote
        // refusal: a credentialed term must not leak through it.
        let err =
            validate_search_term("https://user:s3cret-pw@github.com/openSUSE/\\").unwrap_err();
        assert!(!err.context.contains("s3cret-pw"), "{}", err.context);
        assert!(err.context.contains("github.com"), "{}", err.context);
    }

    #[test]
    fn search_packages_never_echoes_a_credentialed_term() {
        let term = "https://user:s3cret-pw@github.com/openSUSE/";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29%20or%20contains%28title%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29%20or%20contains%28description%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29",
            "<collection><package name=\"x\" project=\"y\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.search_packages(term).unwrap_err();
        assert!(!err.context.contains("s3cret-pw"), "{}", err.context);
        assert!(
            err.context.contains("github.com/openSUSE/"),
            "{}",
            err.context
        );
    }

    #[test]
    fn search_projects_never_echoes_a_credentialed_term() {
        let term = "https://user:s3cret-pw@github.com/openSUSE/";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project?match=contains%28%40name%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29%20or%20contains%28title%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29%20or%20contains%28description%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29",
            "<collection><project name=\"x\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.search_projects(term).unwrap_err();
        assert!(!err.context.contains("s3cret-pw"), "{}", err.context);
        assert!(
            err.context.contains("github.com/openSUSE/"),
            "{}",
            err.context
        );
    }

    #[test]
    fn count_scmsync_projects_never_echoes_prefix_userinfo() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29&limit=1",
            "<collection/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .count_scmsync_projects("https://user:s3cret-pw@github.com/openSUSE/")
            .unwrap_err();
        assert!(!err.context.contains("s3cret-pw"), "{}", err.context);
        assert!(
            err.context.contains("github.com/openSUSE/"),
            "{}",
            err.context
        );
    }

    #[test]
    fn list_scmsync_projects_never_echoes_prefix_userinfo() {
        let prefix = "https://user:s3cret-pw@github.com/openSUSE/";
        let url = "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29&limit=100&offset=0";
        // Total missing: the first refusal site.
        let http = FakeHttp::new().with_get(url, "<collection/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .list_scmsync_projects(prefix, None, None)
            .unwrap_err();
        assert!(!err.context.contains("s3cret-pw"), "{}", err.context);
        assert!(
            err.context.contains("github.com/openSUSE/"),
            "{}",
            err.context
        );
        // Rows missing below the total: the second refusal site.
        let http = FakeHttp::new().with_get(url, "<collection matches=\"2\"/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .list_scmsync_projects(prefix, None, None)
            .unwrap_err();
        assert!(!err.context.contains("s3cret-pw"), "{}", err.context);
        assert!(
            err.context.contains("github.com/openSUSE/"),
            "{}",
            err.context
        );
    }

    #[test]
    fn count_scmsync_projects_response_without_a_count_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=1",
            "<collection/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .count_scmsync_projects("https://github.com/openSUSE/")
                .is_err()
        );
    }

    #[test]
    fn list_scmsync_projects_returns_the_matching_project_names() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            "<collection matches=\"2\"><project name=\"home:alice:branches:foo\"/><project name=\"home:alice:branches:bar\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .list_scmsync_projects("https://github.com/openSUSE/", None, None)
                .unwrap(),
            ScmsyncProjectList {
                projects: vec![
                    "home:alice:branches:foo".to_string(),
                    "home:alice:branches:bar".to_string(),
                ],
                matches: 2,
                offset: 0,
            }
        );
    }

    #[test]
    fn list_scmsync_projects_returns_an_empty_list_for_no_match() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            "<collection matches=\"0\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .list_scmsync_projects("https://github.com/openSUSE/", None, None)
                .unwrap(),
            ScmsyncProjectList {
                projects: vec![],
                matches: 0,
                offset: 0,
            }
        );
    }

    #[test]
    fn list_scmsync_projects_limit_and_offset_ride_the_request() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=2&offset=1",
            "<collection matches=\"3\"><project name=\"home:alice:branches:foo\"/><project name=\"home:alice:branches:bar\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let list = client
            .list_scmsync_projects("https://github.com/openSUSE/", Some(2), Some(1))
            .unwrap();
        assert_eq!(
            list,
            ScmsyncProjectList {
                projects: vec![
                    "home:alice:branches:foo".to_string(),
                    "home:alice:branches:bar".to_string(),
                ],
                matches: 3,
                offset: 1,
            }
        );
        // Offset 1 with limit 2 over 3 matches is the tail page:
        // 1 + 2 reaches the total, so nothing lies past it.
        assert!(!list.truncated());
    }

    #[test]
    fn list_scmsync_projects_mid_page_is_truncated() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=2&offset=0",
            "<collection matches=\"3\"><project name=\"home:alice:branches:foo\"/><project name=\"home:alice:branches:bar\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let list = client
            .list_scmsync_projects("https://github.com/openSUSE/", Some(2), Some(0))
            .unwrap();
        assert_eq!(
            list,
            ScmsyncProjectList {
                projects: vec![
                    "home:alice:branches:foo".to_string(),
                    "home:alice:branches:bar".to_string(),
                ],
                matches: 3,
                offset: 0,
            }
        );
        // Offset 0 with limit 2 over 3 matches is a mid page: 0 + 2
        // falls short of the total, so one match lies past it.
        assert!(list.truncated());
    }

    #[test]
    fn list_scmsync_projects_past_the_end_is_an_empty_page() {
        // An offset past the last match is an empty page, not a
        // malformed response: the total says 3 matches exist, and
        // the requested page starts at 5, so zero rows are expected.
        // The same body at offset 0 stays an error (see the
        // matches-without-projects test): below the total, zero rows
        // are genuinely suspicious.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=2&offset=5",
            "<collection matches=\"3\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let list = client
            .list_scmsync_projects("https://github.com/openSUSE/", Some(2), Some(5))
            .unwrap();
        assert_eq!(
            list,
            ScmsyncProjectList {
                projects: vec![],
                matches: 3,
                offset: 5,
            }
        );
        // Offset 5 with 3 matches is past the end: 5 + 0 lies past
        // the total, so nothing lies past this page either.
        assert!(!list.truncated());
    }

    #[test]
    fn list_scmsync_projects_offset_at_the_total_is_an_empty_page() {
        // The boundary of the past-end rule: a page starting exactly
        // at the total holds no rows, so it reads as empty, not as a
        // malformed response.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=2&offset=3",
            "<collection matches=\"3\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let list = client
            .list_scmsync_projects("https://github.com/openSUSE/", Some(2), Some(3))
            .unwrap();
        assert_eq!(
            list,
            ScmsyncProjectList {
                projects: vec![],
                matches: 3,
                offset: 3,
            }
        );
        assert!(!list.truncated());
    }

    #[test]
    fn list_scmsync_projects_limit_zero_is_an_error() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .list_scmsync_projects("https://github.com/openSUSE/", Some(0), None)
            .unwrap_err();
        // The kind is the contract: the CLI exits 2 on InvalidInput.
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn list_scmsync_projects_propagates_a_not_found_error() {
        // A 404 from the search is a NotFound, not a malformed
        // response: the HTTP status-to-kind mapping lives in
        // `http.rs`; the leaf propagates the kind unchanged.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .list_scmsync_projects("https://github.com/openSUSE/", None, None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn list_scmsync_projects_propagates_a_server_error() {
        // A 5xx from the search is a ServerError, like the 404
        // above: the leaf never turns a transport failure into an
        // empty list.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            ErrorKind::ServerError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .list_scmsync_projects("https://github.com/openSUSE/", None, None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn list_scmsync_projects_decodes_xml_entities_in_names() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            "<collection matches=\"1\"><project name=\"home:alice&amp;bob\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .list_scmsync_projects("https://github.com/openSUSE/", None, None)
                .unwrap(),
            ScmsyncProjectList {
                projects: vec!["home:alice&bob".to_string()],
                matches: 1,
                offset: 0,
            }
        );
    }

    #[test]
    fn list_scmsync_projects_skips_a_project_without_a_name() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            "<collection matches=\"2\"><project name=\"home:alice:branches:foo\"/><project/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let list = client
            .list_scmsync_projects("https://github.com/openSUSE/", None, None)
            .unwrap();
        assert_eq!(
            list,
            ScmsyncProjectList {
                projects: vec!["home:alice:branches:foo".to_string()],
                matches: 2,
                offset: 0,
            }
        );
        assert!(list.truncated());
    }

    #[test]
    fn list_scmsync_projects_without_any_named_project_is_an_error() {
        // The count says one match but no project parsed: the server
        // changed shape underneath us, and an empty list here would
        // hide the result.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            "<collection matches=\"1\"><project/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .list_scmsync_projects("https://github.com/openSUSE/", None, None)
                .is_err()
        );
    }

    #[test]
    fn list_scmsync_projects_rejects_a_quoted_prefix_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.list_scmsync_projects("", None, None).is_err());
        assert!(
            client
                .list_scmsync_projects("x' or '1'='1", None, None)
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn list_scmsync_projects_rejects_a_backslash_prefix_without_http() {
        // A backslash is literal in XPath, but OBS reuses the literal
        // as a SQL LIKE pattern, where it escapes the next character:
        // a trailing backslash would escape the appended `%` and
        // silently change the match, so the term is rejected before
        // any request.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .list_scmsync_projects("https://example.com/foo\\", None, None)
                .is_err()
        );
        assert!(
            client
                .list_scmsync_projects("https://example.com/fo\\o", None, None)
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn list_scmsync_projects_requires_credentials() {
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
    fn list_scmsync_projects_response_without_a_count_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            "<collection/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .list_scmsync_projects("https://github.com/openSUSE/", None, None)
                .is_err()
        );
    }

    #[test]
    fn list_scmsync_projects_response_with_matches_but_no_projects_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=100&offset=0",
            "<collection matches=\"2\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .list_scmsync_projects("https://github.com/openSUSE/", None, None)
                .is_err()
        );
    }

    #[test]
    fn maintenance_project_for_returns_the_maintaining_project() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
            "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .maintenance_project_for("openSUSE:Leap:15.6:Update")
                .unwrap(),
            Some("openSUSE:Maintenance:1234".to_string())
        );
    }

    #[test]
    fn maintenance_project_returns_the_attribute_carrier() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=attribute%2F%40name%3D%27OBS%3AMaintenanceProject%27",
            "<collection matches=\"1\"><project name=\"openSUSE:Maintenance\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.maintenance_project(None).unwrap(),
            "openSUSE:Maintenance".to_string()
        );
    }

    #[test]
    fn maintenance_project_uses_the_attribute_override() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=attribute%2F%40name%3D%27OBS%3ACustomMaintenance%27",
            "<collection matches=\"1\"><project name=\"openSUSE:Maintenance\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .maintenance_project(Some("OBS:CustomMaintenance"))
                .unwrap(),
            "openSUSE:Maintenance".to_string()
        );
    }

    #[test]
    fn maintenance_project_rejects_an_invalid_attribute_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.maintenance_project(Some("no-colon")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn maintenance_project_rejects_a_quoted_attribute_without_http() {
        // The attribute is interpolated into a single-quoted XPath
        // literal, so a quote or a backslash would break out of it.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for attribute in ["OBS:Main'tenance", "OBS:Main\\tenance"] {
            let err = client.maintenance_project(Some(attribute)).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn maintenance_project_errors_without_a_carrier() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=attribute%2F%40name%3D%27OBS%3AMaintenanceProject%27",
            "<collection matches=\"0\"></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.maintenance_project(None).unwrap_err();
        // Not a server fault and never a retry-later: the instance
        // simply has no maintenance project (or the wrong instance
        // was selected).
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("MaintenanceProject"));
    }

    #[test]
    fn maintenance_project_for_returns_none_when_unmaintained() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3AFactory%27",
            "<collection matches=\"0\"></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.maintenance_project_for("openSUSE:Factory").unwrap(),
            None
        );
    }

    #[test]
    fn maintenance_project_for_rejects_a_quoted_target_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.maintenance_project_for("").is_err());
        assert!(client.maintenance_project_for("x' or '1'='1").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn maintenance_project_for_requires_credentials() {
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
    fn search_requires_credentials() {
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
    fn search_rejects_bad_terms() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.search_packages("").is_err());
        assert!(client.search_packages("foo' or '1'='1").is_err());
        assert!(client.search_projects("").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn search_unexpected_response_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27foo%27%29%20or%20contains%28title%2C%27foo%27%29%20or%20contains%28description%2C%27foo%27%29",
            "<collection><package name=\"x\" project=\"y\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.search_packages("foo").is_err());
    }

    const OWNER_SEARCH_FIXTURE: &str = "<collection matches=\"2\">\
        <owner rootproject=\"openSUSE:Factory\" project=\"devel:languages:python\" package=\"foo\">\
        <person name=\"Admin\" role=\"maintainer\"/>\
        <person name=\"scarabeus_iv\" role=\"bugowner\"/>\
        <group name=\"factory-maintainers\" role=\"maintainer\"/>\
        </owner>\
        <owner rootproject=\"openSUSE:Factory\" project=\"openSUSE:Factory\">\
        <person name=\"Admin\" role=\"maintainer\"/>\
        </owner>\
        </collection>";

    const PROJECT_OWNER_SEARCH_FIXTURE: &str = "<collection matches=\"2\">\
        <owner rootproject=\"\" project=\"openSUSE:Tools\">\
        <person name=\"Admin\" role=\"maintainer\"/>\
        <person name=\"scarabeus_iv\" role=\"bugowner\"/>\
        <group name=\"factory-maintainers\" role=\"maintainer\"/>\
        </owner>\
        <owner rootproject=\"\" project=\"openSUSE\">\
        <person name=\"Admin\" role=\"maintainer\"/>\
        </owner>\
        </collection>";

    const PERSON_FIXTURE: &str = "<person>\
        <login>Admin</login><email>admin@example.com</email>\
        <realname>Admin User</realname><state>confirmed</state>\
        <globalrole>Admin</globalrole>\
        </person>";

    const GROUP_FIXTURE: &str = "<group>\
        <title>Reviewers</title>\
        <person userid=\"alice\"/>\
        <person userid=\"bob\"/>\
        </group>";

    const PERSON_SCARABEUS_FIXTURE: &str = "<person>\
        <login>scarabeus_iv</login><email>scarabeus@example.com</email>\
        <state>confirmed</state>\
        </person>";

    #[test]
    fn owner_search_parses_owners() {
        let owners = parse_owners(OWNER_SEARCH_FIXTURE).unwrap();
        assert_eq!(
            owners,
            vec![
                Owner {
                    root_project: "openSUSE:Factory".to_string(),
                    project: "devel:languages:python".to_string(),
                    package: Some("foo".to_string()),
                    persons: vec![
                        NamedRole {
                            name: "Admin".to_string(),
                            role: "maintainer".to_string(),
                            email: None,
                            realname: None,
                        },
                        NamedRole {
                            name: "scarabeus_iv".to_string(),
                            role: "bugowner".to_string(),
                            email: None,
                            realname: None,
                        },
                    ],
                    groups: vec![NamedRole {
                        name: "factory-maintainers".to_string(),
                        role: "maintainer".to_string(),
                        email: None,
                        realname: None,
                    }],
                },
                Owner {
                    root_project: "openSUSE:Factory".to_string(),
                    project: "openSUSE:Factory".to_string(),
                    package: None,
                    persons: vec![NamedRole {
                        name: "Admin".to_string(),
                        role: "maintainer".to_string(),
                        email: None,
                        realname: None,
                    }],
                    groups: vec![],
                },
            ]
        );
    }

    #[test]
    fn owner_search_strips_terminal_controls_from_role_names() {
        // Owner names are logins as the server reports them: escape
        // sequences, bells, and bidirectional marks are stripped at
        // the parse. (Meta role names are stripped at the render
        // only — they round-trip to the server on a role grant.)
        let owners = parse_owners(
            "<collection><owner rootproject=\"openSUSE:Factory\" project=\"devel:languages:python\"><person name=\"Ad\u{1b}[2Jmin\" role=\"maintainer\"/><group name=\"factory\u{7}-maintainers\" role=\"maintainer\"/></owner></collection>",
        )
        .unwrap();
        assert_eq!(owners[0].persons[0].name, "Admin");
        assert_eq!(owners[0].groups[0].name, "factory-maintainers");
    }

    #[test]
    fn owner_search_parsers_are_fail_closed() {
        assert_eq!(parse_owners(""), None);
        assert_eq!(parse_owners("<directory></directory>"), None);
        // A `matches` count that does not parse is unexpected.
        assert_eq!(
            parse_owners("<collection matches=\"many\"></collection>"),
            None
        );
        // An empty collection reads as an empty list.
        assert_eq!(
            parse_owners("<collection matches=\"0\"></collection>"),
            Some(vec![])
        );
        // An owner without its project is skipped, not an error.
        assert_eq!(
            parse_owners("<collection><owner rootproject=\"p\"/></collection>"),
            Some(vec![])
        );
    }

    #[test]
    fn person_parses_everything() {
        let person = parse_person(PERSON_FIXTURE).unwrap();
        assert_eq!(
            person,
            Person {
                login: "Admin".to_string(),
                email: Some("admin@example.com".to_string()),
                realname: Some("Admin User".to_string()),
                state: "confirmed".to_string(),
            }
        );
    }

    #[test]
    fn person_strips_terminal_controls_from_email_and_realname() {
        // The email and real name are account-holder free text.
        let person = parse_person(
            "<person><login>Admin</login><email>ad\u{1b}[2Jmin@example.com</email><realname>Ad\u{7}min\u{202e} User</realname><state>confirmed</state></person>",
        )
        .unwrap();
        assert_eq!(person.email.as_deref(), Some("admin@example.com"));
        assert_eq!(person.realname.as_deref(), Some("Admin User"));
    }

    #[test]
    fn person_without_realname_is_none() {
        let person = parse_person(
            "<person><login>Admin</login><email>a@b.c</email><state>confirmed</state></person>",
        )
        .unwrap();
        assert_eq!(person.realname, None);
    }

    #[test]
    fn person_without_email_parses_with_no_email() {
        let person =
            parse_person("<person><login>Admin</login><state>confirmed</state></person>").unwrap();
        assert_eq!(person.email, None);
    }

    #[test]
    fn person_rejects_malformed_bodies() {
        assert_eq!(parse_person(""), None);
        assert_eq!(parse_person("<collection></collection>"), None);
        assert_eq!(
            parse_person("<person><email>a@b.c</email><state>confirmed</state></person>"),
            None
        );
        assert_eq!(
            parse_person("<person><login>Admin</login><email>a@b.c</email></person>"),
            None
        );
        assert_eq!(
            parse_person(
                "<person><login>Admin</login><email>a@b.c</email><state>confirmed</state>"
            ),
            None
        );
    }

    #[test]
    fn login_validation_matches_the_server_format() {
        assert!(validate_login("Admin").is_ok());
        assert!(validate_login("_alice").is_ok());
        assert!(validate_login("a+b").is_ok());
        assert!(validate_login(".alice").is_ok());
        assert!(validate_login("ab").is_ok());
        assert!(validate_login("a b").is_ok());
        assert!(validate_login("a$b^c-d.e#f*g+h&i'j\"k").is_ok());
        assert!(validate_login("a").is_err());
        assert!(validate_login("").is_err());
        assert!(validate_login("a/b").is_err());
        assert!(validate_login("a?b").is_err());
        assert!(validate_login("a:b").is_err());
        assert!(validate_login(&"a".repeat(101)).is_err());
        assert!(validate_login(&"a".repeat(100)).is_ok());
    }

    #[test]
    fn owners_searches_by_project_and_package_authed() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?project=openSUSE%3AFactory&package=foo",
                OWNER_SEARCH_FIXTURE,
            )
            .with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE)
            .with_get(
                "https://api.opensuse.org/person/scarabeus_iv",
                PERSON_SCARABEUS_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let owners = client.owners("openSUSE:Factory", "foo").unwrap();
        assert_eq!(owners.len(), 2);
        assert_eq!(owners[0].package.as_deref(), Some("foo"));
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/search/owner?project=openSUSE%3AFactory&package=foo"
                        .to_string(),
                    true
                ),
                ("https://api.opensuse.org/person/Admin".to_string(), true),
                (
                    "https://api.opensuse.org/person/scarabeus_iv".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn owners_enriches_persons_with_email_and_realname_via_whois() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?project=openSUSE%3AFactory&package=foo",
                OWNER_SEARCH_FIXTURE,
            )
            .with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE)
            .with_get(
                "https://api.opensuse.org/person/scarabeus_iv",
                PERSON_SCARABEUS_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let owners = client.owners("openSUSE:Factory", "foo").unwrap();
        assert_eq!(owners.len(), 2);
        assert_eq!(
            owners[0].persons,
            vec![
                NamedRole {
                    name: "Admin".to_string(),
                    role: "maintainer".to_string(),
                    email: Some("admin@example.com".to_string()),
                    realname: Some("Admin User".to_string()),
                },
                NamedRole {
                    name: "scarabeus_iv".to_string(),
                    role: "bugowner".to_string(),
                    email: Some("scarabeus@example.com".to_string()),
                    realname: None,
                },
            ]
        );
        // Admin appears in both owner entries: one whois call, not two.
        assert_eq!(
            owners[1].persons,
            vec![NamedRole {
                name: "Admin".to_string(),
                role: "maintainer".to_string(),
                email: Some("admin@example.com".to_string()),
                realname: Some("Admin User".to_string()),
            }]
        );
        // Groups are not persons: no email or realname.
        assert_eq!(owners[0].groups[0].email, None);
        assert_eq!(owners[0].groups[0].realname, None);
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/search/owner?project=openSUSE%3AFactory&package=foo"
                        .to_string(),
                    true
                ),
                ("https://api.opensuse.org/person/Admin".to_string(), true),
                (
                    "https://api.opensuse.org/person/scarabeus_iv".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn owners_whois_failure_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/owner?project=openSUSE%3AFactory&package=foo",
            OWNER_SEARCH_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.owners("openSUSE:Factory", "foo").is_err());
    }

    #[test]
    fn owners_whois_not_found_reads_as_no_email() {
        // A person the search returned but whois 404s is gone since
        // the search: the owner still lists them, with no email.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?project=openSUSE%3AFactory&package=foo",
                OWNER_SEARCH_FIXTURE,
            )
            .with_get_error("https://api.opensuse.org/person/Admin", ErrorKind::NotFound)
            .with_get(
                "https://api.opensuse.org/person/scarabeus_iv",
                PERSON_SCARABEUS_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let owners = client.owners("openSUSE:Factory", "foo").unwrap();
        assert_eq!(owners[0].persons[0].email, None);
        assert_eq!(
            owners[0].persons[1].email.as_deref(),
            Some("scarabeus@example.com")
        );
    }

    #[test]
    fn owners_blank_whois_email_reads_as_no_email() {
        // A whois body with a blank email element carries no email.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?project=openSUSE%3AFactory&package=foo",
                OWNER_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/person/Admin",
                "<person><login>Admin</login><email></email><state>confirmed</state></person>",
            )
            .with_get(
                "https://api.opensuse.org/person/scarabeus_iv",
                PERSON_SCARABEUS_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let owners = client.owners("openSUSE:Factory", "foo").unwrap();
        assert_eq!(owners[0].persons[0].email, None);
        assert_eq!(
            owners[0].persons[1].email.as_deref(),
            Some("scarabeus@example.com")
        );
    }

    #[test]
    fn owners_for_binary_searches_by_binary() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?binary=python3.11",
                OWNER_SEARCH_FIXTURE,
            )
            .with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE)
            .with_get(
                "https://api.opensuse.org/person/scarabeus_iv",
                PERSON_SCARABEUS_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let owners = client.owners_for_binary("python3.11").unwrap();
        assert_eq!(owners.len(), 2);
    }

    #[test]
    fn owners_for_package_searches_by_package() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?package=foo",
                OWNER_SEARCH_FIXTURE,
            )
            .with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE)
            .with_get(
                "https://api.opensuse.org/person/scarabeus_iv",
                PERSON_SCARABEUS_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let owners = client.owners_for_package("foo").unwrap();
        assert_eq!(owners.len(), 2);
        assert_eq!(owners[0].package.as_deref(), Some("foo"));
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/search/owner?package=foo".to_string(),
                    true
                ),
                ("https://api.opensuse.org/person/Admin".to_string(), true),
                (
                    "https://api.opensuse.org/person/scarabeus_iv".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn owners_for_package_empty_rootproject_parses() {
        // The real Container response carries rootproject="": an
        // empty root project is still a present attribute, so the
        // owner parses with an empty root project.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?package=foo",
                "<collection matches=\"1\"><owner rootproject=\"\" project=\"openSUSE:Factory\" package=\"foo\"><person name=\"Admin\" role=\"maintainer\"/></owner></collection>",
            )
            .with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let owners = client.owners_for_package("foo").unwrap();
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0].root_project, "");
        assert_eq!(owners[0].project, "openSUSE:Factory");
    }

    #[test]
    fn owners_for_package_server_400_is_empty() {
        // The server 400s a package-only search when no owner root
        // project contains the package: that is no owners, not
        // invalid input.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/search/owner?package=foo",
            ErrorKind::InvalidInput,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.owners_for_package("foo").unwrap().is_empty());
    }

    #[test]
    fn owners_for_package_server_404_is_empty() {
        // The server 404s when the OBS:OwnerRootProject attribute
        // type itself is absent: again no owners, not a failed
        // lookup.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/search/owner?package=foo",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.owners_for_package("foo").unwrap().is_empty());
    }

    #[test]
    fn owners_for_package_empty_collection_is_empty() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/owner?package=foo",
            "<collection matches=\"0\"></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.owners_for_package("foo").unwrap().is_empty());
    }

    #[test]
    fn owners_for_binary_server_400_stays_an_error() {
        // The 400-to-empty mapping is package-only: the binary
        // search keeps the fail-closed mapping.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/search/owner?binary=python3.11",
            ErrorKind::InvalidInput,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.owners_for_binary("python3.11").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn maintainers_filters_to_the_maintainer_role() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?project=openSUSE%3AFactory&package=foo",
                OWNER_SEARCH_FIXTURE,
            )
            .with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE)
            .with_get(
                "https://api.opensuse.org/person/scarabeus_iv",
                PERSON_SCARABEUS_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.maintainers("openSUSE:Factory", "foo").unwrap(),
            vec![
                NamedRole {
                    name: "Admin".to_string(),
                    role: "maintainer".to_string(),
                    email: Some("admin@example.com".to_string()),
                    realname: Some("Admin User".to_string()),
                },
                NamedRole {
                    name: "factory-maintainers".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                },
                NamedRole {
                    name: "Admin".to_string(),
                    role: "maintainer".to_string(),
                    email: Some("admin@example.com".to_string()),
                    realname: Some("Admin User".to_string()),
                },
            ]
        );
    }

    #[test]
    fn project_maintainers_filters_to_the_maintainer_role() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/owner?project=openSUSE%3ATools",
                PROJECT_OWNER_SEARCH_FIXTURE,
            )
            .with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE)
            .with_get(
                "https://api.opensuse.org/person/scarabeus_iv",
                PERSON_SCARABEUS_FIXTURE,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.project_maintainers("openSUSE:Tools").unwrap(),
            vec![
                NamedRole {
                    name: "Admin".to_string(),
                    role: "maintainer".to_string(),
                    email: Some("admin@example.com".to_string()),
                    realname: Some("Admin User".to_string()),
                },
                NamedRole {
                    name: "factory-maintainers".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                },
                NamedRole {
                    name: "Admin".to_string(),
                    role: "maintainer".to_string(),
                    email: Some("admin@example.com".to_string()),
                    realname: Some("Admin User".to_string()),
                },
            ]
        );
    }

    #[test]
    fn project_owners_unknown_project_is_not_found() {
        // A 404 from the project-only search is a NotFound, not an
        // empty list: the leaf never turns a transport failure into
        // an empty answer. (Contrast `owners_for_package`, where a
        // 400/404 means no owner root project holds the package.)
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/search/owner?project=does-not-exist",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.project_owners("does-not-exist").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn whois_reads_the_person_authed() {
        let http =
            FakeHttp::new().with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let person = client.whois("Admin").unwrap();
        assert_eq!(person.login, "Admin");
        assert_eq!(person.state, "confirmed");
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/person/Admin".to_string(), true)]
        );
    }

    #[test]
    fn whois_sends_the_bearer_token() {
        let http =
            FakeHttp::new().with_get("https://api.opensuse.org/person/Admin", PERSON_FIXTURE);
        let client = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "tok3n".to_string(),
            },
        )
        .unwrap();
        let person = client.whois("Admin").unwrap();
        assert_eq!(person.login, "Admin");
        assert_eq!(
            http.get_bearer_tokens(),
            vec![(
                "https://api.opensuse.org/person/Admin".to_string(),
                Some("tok3n".to_string())
            )]
        );
    }

    #[test]
    fn group_members_reads_the_member_logins() {
        let http =
            FakeHttp::new().with_get("https://api.opensuse.org/group/reviewers", GROUP_FIXTURE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.group_members("reviewers").unwrap(),
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/group/reviewers".to_string(), true)]
        );
    }

    #[test]
    fn group_members_empty_group_is_an_empty_list() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/group/empty",
            "<group><title>Empty</title></group>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.group_members("empty").unwrap().is_empty());
    }

    #[test]
    fn group_members_unexpected_response_is_an_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/group/reviewers",
            "<person><login>alice</login></person>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.group_members("reviewers").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn owner_and_whois_reads_require_credentials() {
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn owner_and_whois_reads_reject_bad_inputs() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.owners("openSUSE:Factory", "foo/bar").is_err());
        assert!(client.owners_for_binary("python3.11/x").is_err());
        assert!(client.owners_for_package("foo/bar").is_err());
        assert!(client.whois("a").is_err());
        assert!(client.whois("a/b").is_err());
        assert!(client.group_members("a/b").is_err());
        assert!(client.group_members("").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn link_target_reads_linkinfo() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            DIRECTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.link_target("openSUSE:Factory", "foo").unwrap(),
            Some(("home:Admin".to_string(), "foo".to_string()))
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                true
            )]
        );
    }

    #[test]
    fn link_target_without_linkinfo_is_none() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            "<directory><entry name=\"foo.spec\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(client.link_target("openSUSE:Factory", "foo").unwrap(), None);
    }

    #[test]
    fn link_target_missing_package_is_an_error() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.link_target("openSUSE:Factory", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn link_target_rejects_bad_names() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.link_target("openSUSE:Factory", "foo/bar").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn expand_link_merges_a_branch_link_three_ways_against_its_baserev() {
        // The tarball-rename case from the skill's gate: the branch
        // renamed foo-1.0.tar.gz to foo-2.0.tar.gz and changed
        // foo.spec; the target changed foo.changes and added
        // newfile since baserev, and both sides changed foo.conf.
        // The merged listing keeps the branch's spec, new tarball
        // and foo.conf, drops the old tarball, and takes the
        // target's current changes and newfile.
        const BRANCH_LINK: &str = "<link project=\"openSUSE:Factory\" package=\"foo\" baserev=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><patches><branch/></patches></link>";
        const BRANCH_LISTING: &str = "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo-2.0.tar.gz\" md5=\"22222222222222222222222222222222\" size=\"200\" mtime=\"1700000001\"/><entry name=\"foo.changes\" md5=\"33333333333333333333333333333333\" size=\"300\" mtime=\"1700000002\"/><entry name=\"foo.conf\" md5=\"88888888888888888888888888888888\" size=\"150\" mtime=\"1700000003\"/><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\"/></directory>";
        const TARGET_CURRENT: &str = "<directory name=\"foo\" rev=\"9\" vrev=\"1\" srcmd5=\"cccccccccccccccccccccccccccccccc\"><entry name=\"foo.spec\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo-1.0.tar.gz\" md5=\"55555555555555555555555555555555\" size=\"200\" mtime=\"1700000001\"/><entry name=\"foo.changes\" md5=\"66666666666666666666666666666666\" size=\"300\" mtime=\"1700000002\"/><entry name=\"foo.conf\" md5=\"99999999999999999999999999999999\" size=\"150\" mtime=\"1700000003\"/><entry name=\"newfile\" md5=\"77777777777777777777777777777777\" size=\"400\" mtime=\"1700000003\"/></directory>";
        const TARGET_AT_BASEREV: &str = "<directory name=\"foo\" rev=\"4\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo-1.0.tar.gz\" md5=\"55555555555555555555555555555555\" size=\"200\" mtime=\"1700000001\"/><entry name=\"foo.changes\" md5=\"33333333333333333333333333333333\" size=\"300\" mtime=\"1700000002\"/><entry name=\"foo.conf\" md5=\"00000000000000000000000000000000\" size=\"150\" mtime=\"1700000003\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                BRANCH_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_link",
                BRANCH_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                TARGET_CURRENT,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                TARGET_AT_BASEREV,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("home:alice", "foo", None).unwrap();
        assert_eq!(
            expanded.target,
            Some(("openSUSE:Factory".to_string(), "foo".to_string()))
        );
        assert_eq!(
            expanded.baserev.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(expanded.branch);
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.md5.as_deref(), f.size))
                .collect::<Vec<_>>(),
            vec![
                (
                    "foo-2.0.tar.gz",
                    Some("22222222222222222222222222222222"),
                    Some(200)
                ),
                (
                    "foo.changes",
                    Some("66666666666666666666666666666666"),
                    Some(300)
                ),
                (
                    "foo.conf",
                    Some("88888888888888888888888888888888"),
                    Some(150)
                ),
                (
                    "foo.spec",
                    Some("11111111111111111111111111111111"),
                    Some(100)
                ),
                (
                    "newfile",
                    Some("77777777777777777777777777777777"),
                    Some(400)
                ),
            ]
        );
        // The levels are the two chain steps, outermost first: the
        // branch's own listing, then the target's current listing.
        // The base listing at baserev is not a level — it is the
        // branch's base, not a step of the chain.
        assert_eq!(
            expanded
                .levels
                .iter()
                .map(|level| (level.project.as_str(), level.package.as_str()))
                .collect::<Vec<_>>(),
            vec![("home:alice", "foo"), ("openSUSE:Factory", "foo")]
        );
        assert_eq!(expanded.levels[0].rev, None);
        assert_eq!(expanded.levels[1].rev, None);
        assert_eq!(
            expanded.levels[0]
                .files
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "_link",
                "foo-2.0.tar.gz",
                "foo.changes",
                "foo.conf",
                "foo.spec"
            ]
        );
        assert_eq!(
            expanded.levels[1]
                .files
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "foo-1.0.tar.gz",
                "foo.changes",
                "foo.conf",
                "foo.spec",
                "newfile"
            ]
        );
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo/_link".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn expand_link_overlays_a_plain_link_on_its_target() {
        // A plain link (no <branch/>): the package's own files
        // overlay the target's, with no baserev merge.
        const PLAIN_LINK: &str = "<link project=\"openSUSE:Factory\" package=\"foo\"><patches><apply name=\"foo.patch\"/></patches></link>";
        const LINK_LISTING: &str = "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.patch\" md5=\"22222222222222222222222222222222\" size=\"200\" mtime=\"1700000001\"/><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\"/></directory>";
        const TARGET_LISTING: &str = "<directory name=\"foo\" rev=\"9\" vrev=\"1\" srcmd5=\"cccccccccccccccccccccccccccccccc\"><entry name=\"foo.spec\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"33333333333333333333333333333333\" size=\"300\" mtime=\"1700000002\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                LINK_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_link",
                PLAIN_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                TARGET_LISTING,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("home:alice", "foo", None).unwrap();
        assert_eq!(
            expanded.target,
            Some(("openSUSE:Factory".to_string(), "foo".to_string()))
        );
        assert_eq!(expanded.baserev, None);
        assert!(!expanded.branch);
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.md5.as_deref(), f.size))
                .collect::<Vec<_>>(),
            vec![
                (
                    "foo.changes",
                    Some("33333333333333333333333333333333"),
                    Some(300)
                ),
                (
                    "foo.patch",
                    Some("22222222222222222222222222222222"),
                    Some(200)
                ),
                (
                    "foo.spec",
                    Some("11111111111111111111111111111111"),
                    Some(100)
                ),
            ]
        );
    }

    #[test]
    fn expand_link_on_a_plain_package_lists_its_own_files() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            "<directory name=\"foo\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"567\" mtime=\"1700000001\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("openSUSE:Factory", "foo", None).unwrap();
        assert_eq!(expanded.target, None);
        assert_eq!(expanded.baserev, None);
        assert!(!expanded.branch);
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.size))
                .collect::<Vec<_>>(),
            vec![("foo.changes", Some(567)), ("foo.spec", Some(1234))]
        );
        // Only the listing is read: no _link, so no cat.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn expand_link_leaves_size_absent_when_the_listing_carries_none() {
        // A listing entry without a size attribute carries no size
        // to forward: the merged file leaves it absent rather than
        // guessing one.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            "<directory name=\"foo\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/><entry name=\"nosize.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("openSUSE:Factory", "foo", None).unwrap();
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.size))
                .collect::<Vec<_>>(),
            vec![("foo.spec", Some(1234)), ("nosize.spec", None)]
        );
    }

    #[test]
    fn expand_link_refuses_a_link_cycle() {
        // A link pointing at itself would loop forever; the
        // depth cap fails it instead.
        const SELF_LINK: &str = "<link project=\"home:alice\" package=\"foo\"><patches><apply name=\"foo.patch\"/></patches></link>";
        const SELF_LISTING: &str = "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_link\"/><linkinfo project=\"home:alice\" package=\"foo\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                SELF_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_link",
                SELF_LINK,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.expand_link("home:alice", "foo", None).unwrap_err();
        // One kind for depth-exceeded, like the forward-check arm: the chain comes from the server's packages, not the caller's input.
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("deeper than 5 levels"),
            "err: {}",
            err.context
        );
        assert_eq!(
            err.remediation(),
            "check the _link files for a cycle",
            "retrying never resolves a cyclic _link chain; got {}",
            err.context
        );
    }

    #[test]
    fn expand_link_rejects_bad_names() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .expand_link("openSUSE:Factory", "foo/bar", None)
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn expand_link_keeps_a_deeper_targets_untouched_file_through_a_branch_chain() {
        // Branch-of-branch: home:alice/foo branches home:bob/foo,
        // which branches openSUSE:Factory/foo. The deepest target
        // holds `g`, which neither branch touched; each level merges
        // against the target's expanded listing, so `g` survives.
        // The listings are complete branch listings, as OBS serves
        // them: a branch lists the files it inherited too.
        const P_LINK: &str = "<link project=\"home:bob\" package=\"foo\" baserev=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><patches><branch/></patches></link>";
        const P_LISTING: &str = "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"><entry name=\"f\" md5=\"22222222222222222222222222222222\" size=\"100\" mtime=\"1700000000\"/><entry name=\"g\" md5=\"33333333333333333333333333333333\" size=\"100\" mtime=\"1700000000\"/><entry name=\"h\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_link\"/><linkinfo project=\"home:bob\" package=\"foo\"/></directory>";
        const T1_LINK: &str = "<link project=\"openSUSE:Factory\" package=\"foo\" baserev=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><patches><branch/></patches></link>";
        const T1_LISTING: &str = "<directory name=\"foo\" rev=\"7\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"f\" md5=\"22222222222222222222222222222222\" size=\"100\" mtime=\"1700000000\"/><entry name=\"g\" md5=\"33333333333333333333333333333333\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\"/></directory>";
        const T1_AT_B1_LISTING: &str = "<directory name=\"foo\" rev=\"4\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"f\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"g\" md5=\"33333333333333333333333333333333\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\"/></directory>";
        const T2_CURRENT: &str = "<directory name=\"foo\" rev=\"9\" vrev=\"1\" srcmd5=\"cccccccccccccccccccccccccccccccc\"><entry name=\"f\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"g\" md5=\"33333333333333333333333333333333\" size=\"100\" mtime=\"1700000000\"/></directory>";
        const T2_AT_B2: &str = "<directory name=\"foo\" rev=\"3\" vrev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"f\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"g\" md5=\"33333333333333333333333333333333\" size=\"100\" mtime=\"1700000000\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                P_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_link",
                P_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo",
                T1_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo/_link",
                T1_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                T2_CURRENT,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                T2_AT_B2,
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                T1_AT_B1_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo/_link?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                T1_LINK,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("home:alice", "foo", None).unwrap();
        assert_eq!(
            expanded.target,
            Some(("home:bob".to_string(), "foo".to_string()))
        );
        assert_eq!(
            expanded.baserev.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(expanded.branch);
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.md5.as_deref()))
                .collect::<Vec<_>>(),
            vec![
                ("f", Some("22222222222222222222222222222222")),
                ("g", Some("33333333333333333333333333333333")),
                ("h", Some("44444444444444444444444444444444")),
            ]
        );
    }

    #[test]
    fn expand_link_keeps_a_deeper_targets_untouched_file_through_a_plain_link_to_a_branch() {
        // A plain link to a branch package: the branch's expanded
        // listing (which keeps the deepest target's untouched `g`)
        // is overlaid with the plain link's own files.
        const P_LINK: &str = "<link project=\"home:bob\" package=\"foo\"><patches><apply name=\"foo.patch\"/></patches></link>";
        const P_LISTING: &str = "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"><entry name=\"foo.patch\" md5=\"55555555555555555555555555555555\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_link\"/><linkinfo project=\"home:bob\" package=\"foo\"/></directory>";
        const T1_LINK: &str = "<link project=\"openSUSE:Factory\" package=\"foo\" baserev=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><patches><branch/></patches></link>";
        const T1_LISTING: &str = "<directory name=\"foo\" rev=\"7\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"f\" md5=\"22222222222222222222222222222222\" size=\"100\" mtime=\"1700000000\"/><entry name=\"g\" md5=\"33333333333333333333333333333333\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\"/></directory>";
        const T2_CURRENT: &str = "<directory name=\"foo\" rev=\"9\" vrev=\"1\" srcmd5=\"cccccccccccccccccccccccccccccccc\"><entry name=\"f\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"g\" md5=\"33333333333333333333333333333333\" size=\"100\" mtime=\"1700000000\"/></directory>";
        const T2_AT_B2: &str = "<directory name=\"foo\" rev=\"3\" vrev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"f\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"g\" md5=\"33333333333333333333333333333333\" size=\"100\" mtime=\"1700000000\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                P_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_link",
                P_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo",
                T1_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo/_link",
                T1_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                T2_CURRENT,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                T2_AT_B2,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("home:alice", "foo", None).unwrap();
        assert_eq!(
            expanded.target,
            Some(("home:bob".to_string(), "foo".to_string()))
        );
        assert_eq!(expanded.baserev, None);
        assert!(!expanded.branch);
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.md5.as_deref()))
                .collect::<Vec<_>>(),
            vec![
                ("f", Some("22222222222222222222222222222222")),
                ("foo.patch", Some("55555555555555555555555555555555")),
                ("g", Some("33333333333333333333333333333333")),
            ]
        );
    }

    #[test]
    fn expand_link_pins_a_plain_link_at_its_baserev() {
        // A plain link carrying a baserev pins its target at
        // the baserev: the merge is a two-way overlay at the
        // pinned listing, never the target's latest.
        const PLAIN_LINK: &str = "<link project=\"openSUSE:Factory\" package=\"foo\" baserev=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><patches><apply name=\"foo.patch\"/></patches></link>";
        const LINK_LISTING: &str = "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.patch\" md5=\"22222222222222222222222222222222\" size=\"200\" mtime=\"1700000001\"/><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\"/></directory>";
        const TARGET_LISTING: &str = "<directory name=\"foo\" rev=\"9\" vrev=\"1\" srcmd5=\"cccccccccccccccccccccccccccccccc\"><entry name=\"foo.spec\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"33333333333333333333333333333333\" size=\"300\" mtime=\"1700000002\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                LINK_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_link",
                PLAIN_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                TARGET_LISTING,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("home:alice", "foo", None).unwrap();
        assert_eq!(
            expanded.target,
            Some(("openSUSE:Factory".to_string(), "foo".to_string()))
        );
        assert_eq!(
            expanded.baserev,
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string())
        );
        assert!(!expanded.branch);
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.md5.as_deref()))
                .collect::<Vec<_>>(),
            vec![
                ("foo.changes", Some("33333333333333333333333333333333")),
                ("foo.patch", Some("22222222222222222222222222222222")),
                ("foo.spec", Some("11111111111111111111111111111111")),
            ]
        );
        // The target is read once, at the pin: the listing, the
        // _link, and the pinned target listing.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo/_link".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn expand_link_overlays_a_branch_link_without_a_baserev() {
        // A branch link without a baserev has no base to merge
        // against, so it overlays like a plain link — but it still
        // reports itself as a branch.
        const BRANCH_LINK: &str = "<link project=\"openSUSE:Factory\" package=\"foo\"><patches><branch/></patches></link>";
        const LINK_LISTING: &str = "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\"/></directory>";
        const TARGET_LISTING: &str = "<directory name=\"foo\" rev=\"9\" vrev=\"1\" srcmd5=\"cccccccccccccccccccccccccccccccc\"><entry name=\"foo.spec\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"33333333333333333333333333333333\" size=\"300\" mtime=\"1700000002\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                LINK_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_link",
                BRANCH_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                TARGET_LISTING,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("home:alice", "foo", None).unwrap();
        assert_eq!(
            expanded.target,
            Some(("openSUSE:Factory".to_string(), "foo".to_string()))
        );
        assert_eq!(expanded.baserev, None);
        assert!(expanded.branch);
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.md5.as_deref()))
                .collect::<Vec<_>>(),
            vec![
                ("foo.changes", Some("33333333333333333333333333333333")),
                ("foo.spec", Some("11111111111111111111111111111111")),
            ]
        );
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo/_link".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn expand_link_pins_the_target_to_the_links_rev() {
        // A `_link` with a `rev` pins the target read to it: the
        // target GET carries `?rev=9`.
        const PLAIN_LINK: &str = "<link project=\"openSUSE:Factory\" package=\"foo\" rev=\"9\"><patches><apply name=\"foo.patch\"/></patches></link>";
        const LINK_LISTING: &str = "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"11111111111111111111111111111111\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_link\"/><linkinfo project=\"openSUSE:Factory\" package=\"foo\"/></directory>";
        const TARGET_AT_REV: &str = "<directory name=\"foo\" rev=\"9\" vrev=\"1\" srcmd5=\"cccccccccccccccccccccccccccccccc\"><entry name=\"foo.spec\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"33333333333333333333333333333333\" size=\"300\" mtime=\"1700000002\"/></directory>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                LINK_LISTING,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_link",
                PLAIN_LINK,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=9",
                TARGET_AT_REV,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expanded = client.expand_link("home:alice", "foo", None).unwrap();
        assert_eq!(
            expanded
                .files
                .iter()
                .map(|f| (f.name.as_str(), f.md5.as_deref()))
                .collect::<Vec<_>>(),
            vec![
                ("foo.changes", Some("33333333333333333333333333333333")),
                ("foo.spec", Some("11111111111111111111111111111111")),
            ]
        );
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo/_link".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo?rev=9".to_string(),
                    true
                ),
            ]
        );
    }

    /// The request-search URL `open_requests_for_package` builds,
    /// for the FakeHttp fixture keys. The URL builder itself is
    /// tested separately; here it only supplies the fixture key.
    fn requests_url(project: &str, package: &str) -> String {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client
            .package_requests_search_url(project, package)
            .unwrap()
    }

    const OLD_PACKAGES_FIXTURE: &str = "<directory>\
        <entry name=\"common-one\"/><entry name=\"common-two\"/>\
        <entry name=\"common-three\"/><entry name=\"old-only\"/>\
        </directory>";

    const NEW_PACKAGES_FIXTURE: &str = "<directory>\
        <entry name=\"common-one\"/><entry name=\"common-two\"/>\
        <entry name=\"common-three\"/><entry name=\"new-only\"/>\
        </directory>";

    /// A FakeHttp with the two project listings and the file
    /// listings for the shared packages: `common-one` and
    /// `common-three` identical on both sides, `common-two` with a
    /// changed `foo.spec`.
    fn diff_http() -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/old",
                OLD_PACKAGES_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/new",
                NEW_PACKAGES_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/old/common-one",
                "<directory><entry name=\"a.spec\" md5=\"11111111111111111111111111111111\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/new/common-one",
                "<directory><entry name=\"a.spec\" md5=\"11111111111111111111111111111111\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/old/common-two",
                "<directory><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/new/common-two",
                "<directory><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/old/common-three",
                "<directory><entry name=\"c.spec\" md5=\"22222222222222222222222222222222\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/new/common-three",
                "<directory><entry name=\"c.spec\" md5=\"22222222222222222222222222222222\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/old/common-two/foo.spec",
                b"Version: 1.0\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/new/common-two/foo.spec",
                b"Version: 1.1\n",
            )
    }

    #[test]
    fn project_diff_classifies_packages() {
        let http = diff_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diffs = client.project_diff("old", "new", &[], &[], false).unwrap();
        assert_eq!(
            diffs
                .iter()
                .map(|d| (d.name.as_str(), d.status))
                .collect::<Vec<_>>(),
            vec![
                ("common-one", PackageDiffStatus::Identical),
                ("common-three", PackageDiffStatus::Identical),
                ("common-two", PackageDiffStatus::Differs),
                ("new-only", PackageDiffStatus::OnlyInNew),
                ("old-only", PackageDiffStatus::OnlyInOld),
            ]
        );
        assert_eq!(diffs[0].files, Vec::<FilePatch>::new());
        assert_eq!(diffs[0].requests, Vec::<String>::new());
        let changed = &diffs[2];
        assert_eq!(
            changed.files,
            vec![FilePatch {
                filename: "foo.spec".to_string(),
                status: FilePatchStatus::Modified,
                diff: "--- a/foo.spec\n+++ b/foo.spec\n@@ -1 +1 @@\n-Version: 1.0\n+Version: 1.1\n"
                    .to_string(),
                binary: false,
                md5: None,
                size: None,
            }]
        );
    }

    #[test]
    fn project_diff_include_and_exclude_narrow_the_diff() {
        let http = diff_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diffs = client
            .project_diff("old", "new", &["common-two"], &[], false)
            .unwrap();
        assert_eq!(
            diffs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["common-two"]
        );
        let http = diff_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diffs = client
            .project_diff("old", "new", &[], &["common-two"], false)
            .unwrap();
        assert_eq!(
            diffs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["common-one", "common-three", "new-only", "old-only"]
        );
        let http = diff_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diffs = client
            .project_diff("old", "new", &["common-one"], &["common-one"], false)
            .unwrap();
        assert_eq!(diffs, Vec::<PackageDiff>::new());
    }

    #[test]
    fn project_diff_annotations_carry_open_request_ids() {
        let http = diff_http().with_get(
            &requests_url("new", "common-two"),
            "<collection matches=\"1\"><request id=\"42\"/></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diffs = client.project_diff("old", "new", &[], &[], true).unwrap();
        let changed = diffs
            .iter()
            .find(|d| d.name == "common-two")
            .expect("common-two differs");
        assert_eq!(changed.requests, vec!["42".to_string()]);
        let identical = diffs
            .iter()
            .find(|d| d.name == "common-one")
            .expect("common-one identical");
        assert_eq!(identical.requests, Vec::<String>::new());
    }

    #[test]
    fn project_diff_annotation_requires_credentials() {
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
    fn project_diff_rejects_bad_names_without_requesting() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .project_diff("old", "new", &["bad/name"], &[], false)
                .is_err()
        );
        assert!(
            client
                .project_diff("old", "new", &[], &["bad/name"], false)
                .is_err()
        );
        assert!(client.project_diff("o/l", "new", &[], &[], false).is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn diff_packages_diffs_differently_named_packages() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/old/old-pkg",
                "<directory><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/new/new-pkg",
                "<directory><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/><entry name=\"extra.txt\" md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/old/old-pkg/foo.spec",
                b"Version: 1.0\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/new/new-pkg/foo.spec",
                b"Version: 1.1\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/new/new-pkg/extra.txt",
                b"extra\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let patches = client
            .diff_packages("old", "old-pkg", "new", "new-pkg")
            .unwrap();
        assert_eq!(
            patches
                .iter()
                .map(|file| (file.filename.as_str(), file.status))
                .collect::<Vec<_>>(),
            vec![
                ("extra.txt", FilePatchStatus::Added),
                ("foo.spec", FilePatchStatus::Modified),
            ]
        );
        assert!(patches[1].diff.contains("-Version: 1.0\n+Version: 1.1\n"));
    }

    #[test]
    fn scmsync_internal_files_match_by_name_only() {
        // The skip consults no package state: a native package
        // carrying a file of the same name has it skipped too.
        assert!(ObsClient::is_scmsync_internal_file("_scmsync.obsinfo"));
        assert!(ObsClient::is_scmsync_internal_file(
            "build.specials.obscpio"
        ));
        assert!(!ObsClient::is_scmsync_internal_file("foo.spec"));
        assert!(!ObsClient::is_scmsync_internal_file("_scmsync.obsinfo.bak"));
    }

    #[test]
    fn diff_packages_skips_scmsync_internal_files() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/old/pkg",
                "<directory><entry name=\"_scmsync.obsinfo\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/new/pkg",
                "<directory><entry name=\"_scmsync.obsinfo\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/><entry name=\"build.specials.obscpio\" md5=\"cccccccccccccccccccccccccccccccc\"/><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/old/pkg/foo.spec",
                b"Version: 1.0\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/new/pkg/foo.spec",
                b"Version: 1.1\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let patches = client.diff_packages("old", "pkg", "new", "pkg").unwrap();
        assert_eq!(
            patches
                .iter()
                .map(|file| file.filename.as_str())
                .collect::<Vec<_>>(),
            vec!["foo.spec"]
        );
        assert!(
            http.get_calls()
                .iter()
                .all(|(url, _)| !url.contains("_scmsync.obsinfo")
                    && !url.contains("build.specials.obscpio")),
            "scmsync files must not be fetched: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn diff_packages_missing_package_is_error_not_partial() {
        // The old side reads; the new side's listing 404s, so the
        // diff is an error, never a partial list of the old side's
        // files.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/old/old-pkg",
                "<directory><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/new/new-pkg",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .diff_packages("old", "old-pkg", "new", "new-pkg")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn diff_packages_rejects_bad_names_without_requesting() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.diff_packages("o/l", "a", "new", "b").is_err());
        assert!(client.diff_packages("old", "a/b", "new", "b").is_err());
        assert!(client.diff_packages("old", "a", "n/w", "b").is_err());
        assert!(client.diff_packages("old", "a", "new", "b/c").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn search_projects_match_source_or_target() {
        let search = search_without_states().projects(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "source[@project='foo' or @project='bar'] or target[@project='foo' or @project='bar']"
        );
    }

    #[test]
    fn search_packages_match_source_or_target() {
        let search = search_without_states().packages(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "source[@package='foo' or @package='bar'] or target[@package='foo' or @package='bar']"
        );
    }

    #[test]
    fn debug_create_package_probe_reports_each_retry() {
        // One 404 on the just-created project, then the PUT lands:
        // the probe line names the retry against the 30 s budget.
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new()
            .with_put_error_sequence(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &[ErrorKind::NotFound],
            )
            .with_put(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug);
        assert!(
            client
                .create_package(
                    "home:alice",
                    "foo",
                    "Foo",
                    "Live test package",
                    &DryRun::new(false)
                )
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 2);
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["retry: create_package registration probe 1/30s: still not found".to_string()]
        );
    }

    #[test]
    fn project_meta_rejects_text_inside_attribute_only_children() {
        // An attribute-only child is read by its attributes alone,
        // so text inside one would vanish: the gate rejects it, at
        // every level the project parser covers.
        for (body, child, element) in [
            (
                "<project name=\"p\"><repository name=\"standard\"><arch>x86_64</arch><path project=\"a\" repository=\"b\">junk</path></repository></project>",
                "path",
                "repository",
            ),
            (
                "<project name=\"p\"><repository name=\"standard\"><arch>x86_64</arch><releasetarget project=\"a\" repository=\"b\">junk</releasetarget></repository></project>",
                "releasetarget",
                "repository",
            ),
            (
                "<project name=\"p\"><repository name=\"standard\"><arch>x86_64</arch><hostsystem project=\"a\" repository=\"b\">junk</hostsystem></repository></project>",
                "hostsystem",
                "repository",
            ),
            (
                "<project name=\"p\"><repository name=\"standard\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com\" repotype=\"rpmmd\"><master url=\"https://m.example.com\">junk</master></download></repository></project>",
                "master",
                "download",
            ),
            (
                "<project name=\"p\"><devel project=\"a\">junk</devel></project>",
                "devel",
                "project",
            ),
            (
                "<project name=\"p\"><person userid=\"alice\" role=\"maintainer\">junk</person></project>",
                "person",
                "project",
            ),
            (
                "<project name=\"p\"><group groupid=\"g\" role=\"maintainer\">junk</group></project>",
                "group",
                "project",
            ),
        ] {
            let err = parse_project_meta(body).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.context
                    .contains(&format!("text in <{child}> in <{element}>")),
                "{body}: {}",
                err.context
            );
        }
    }

    #[test]
    fn project_meta_rejects_a_duplicate_devel() {
        // A second `<devel>` carrying a project is rejected, not
        // read as the first: a single-value child with two
        // occurrences has no defined kept value, like `<master>` in
        // a download.
        for body in [
            "<project name=\"p\"><devel project=\"a\"/><devel project=\"b\"/></project>",
            "<project name=\"p\"><devel project=\"a\"/><devel project=\"a\"/></project>",
        ] {
            let err = parse_project_meta(body).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.context.contains("duplicate <devel> in <project>"),
                "{body}: {}",
                err.context
            );
        }
        // A `<devel>` without a `project` attribute carries no value
        // and is skipped while scanning: one before the valued one,
        // and one on its own, both read fine.
        let meta =
            parse_project_meta("<project name=\"p\"><devel/><devel project=\"a\"/></project>")
                .unwrap();
        assert_eq!(meta.devel.as_deref(), Some("a"));
        let meta = parse_project_meta("<project name=\"p\"><devel/></project>").unwrap();
        assert_eq!(meta.devel, None);
    }

    #[test]
    fn package_meta_rejects_a_duplicate_devel() {
        // A second `<devel>` carrying a project is rejected, not
        // read as the first: a single-value child with two
        // occurrences has no defined kept value.
        for body in [
            "<package name=\"foo\" project=\"p\"><devel project=\"a\"/><devel project=\"b\"/></package>",
            "<package name=\"foo\" project=\"p\"><devel project=\"a\"/><devel project=\"a\"/></package>",
        ] {
            let err = parse_package_meta(body).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.context.contains("duplicate <devel> in <package>"),
                "{body}: {}",
                err.context
            );
        }
        // A `<devel>` without a `project` attribute carries no value
        // and is skipped while scanning: one before the valued one,
        // and one on its own, both read fine.
        let meta = parse_package_meta(
            "<package name=\"foo\" project=\"p\"><devel/><devel project=\"a\" package=\"foo\"/></package>",
        )
        .unwrap();
        assert_eq!(meta.devel, Some(("a".to_string(), "foo".to_string())));
        let meta =
            parse_package_meta("<package name=\"foo\" project=\"p\"><devel/></package>").unwrap();
        assert_eq!(meta.devel, None);
    }

    #[test]
    fn package_meta_rejects_stray_text_cdata_and_a_commented_devel() {
        // The package inner is gated like the project inner: stray
        // text and CDATA sections are rejected, and a `<devel>`
        // hidden in a comment is rejected instead of being found by
        // the descendant readers.
        for (body, fragment) in [
            (
                "<package name=\"foo\" project=\"p\">junk<title>t</title></package>",
                "stray text in <package>",
            ),
            (
                "<package name=\"foo\" project=\"p\"><![CDATA[junk]]></package>",
                "CDATA section in <package>",
            ),
            (
                "<package name=\"foo\" project=\"p\"><!-- <devel project=\"a\"/> --></package>",
                "hidden <devel> in <package>",
            ),
        ] {
            let err = parse_package_meta(body).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.context.contains("unexpected OBS package meta response"),
                "{body}: {}",
                err.context
            );
            assert!(err.context.contains(fragment), "{body}: {}", err.context);
        }
        // Unmodeled settings outside the typed model still parse:
        // the gate skips them whole.
        let meta = parse_package_meta(
            "<package name=\"foo\" project=\"p\"><title>t</title><lock><enable/></lock></package>",
        )
        .unwrap();
        assert_eq!(meta.title.as_deref(), Some("t"));
    }

    #[test]
    fn project_meta_rejects_a_duplicate_title() {
        let err =
            parse_project_meta("<project name=\"p\"><title>a</title><title>b</title></project>")
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("duplicate <title>"), "{}", err.context);
    }

    #[test]
    fn package_meta_rejects_a_duplicate_title() {
        let err = parse_package_meta(
            "<package name=\"p\" project=\"q\"><title>a</title><title>b</title></package>",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("duplicate <title>"), "{}", err.context);
    }

    #[test]
    fn parse_person_rejects_a_duplicate_login() {
        assert_eq!(
            parse_person(
                "<person><login>alice</login><login>bob</login><state>confirmed</state></person>"
            ),
            None
        );
    }

    #[test]
    fn project_meta_skips_unmodeled_children() {
        // Unmodeled children are skipped, not rejected: real meta
        // carries settings outside the typed model, and the write
        // path preserves them.
        let meta = parse_project_meta(
            "<project name=\"p\"><foo>x</foo><lock><enable/></lock><project name=\"x\"><foo>y</foo></project></project>",
        )
        .unwrap();
        assert_eq!(meta.name, "p");
        assert!(meta.repositories.is_empty());
    }

    #[test]
    fn parse_link_reads_project_package_rev_and_baserev() {
        let link = parse_link(
            "<link project=\"a:b\" package=\"foo\" rev=\"123\" baserev=\"12\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert_eq!(link.project, "a:b");
        assert_eq!(link.package, "foo");
        assert_eq!(link.rev, Some(RevisionSpec::Rev(123)));
        assert_eq!(link.baserev, Some(RevisionSpec::Rev(12)));
        assert!(!link.branch);
        // A prolog before the link is fine.
        let link = parse_link(
            "<?xml version=\"1.0\"?>\n<link package=\"foo\" project=\"a:b\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert_eq!(
            (link.project, link.package),
            ("a:b".to_string(), "foo".to_string())
        );
        // A missing or empty attribute reads as the linking
        // package's own project/package, never a partial target.
        let link = parse_link("<link package=\"foo\"/>", "own:proj", "own-pkg").unwrap();
        assert_eq!(
            (link.project, link.package),
            ("own:proj".to_string(), "foo".to_string())
        );
        let link = parse_link("<link project=\"a:b\"/>", "own:proj", "own-pkg").unwrap();
        assert_eq!(
            (link.project, link.package),
            ("a:b".to_string(), "own-pkg".to_string())
        );
        let link = parse_link(
            "<link project=\"\" package=\"foo\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert_eq!(
            (link.project, link.package),
            ("own:proj".to_string(), "foo".to_string())
        );
        // A link naming neither a project nor a package is
        // unreadable, never a self-link.
        let err = parse_link("<link/>", "own:proj", "own-pkg").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("unreadable _link"), "{}", err.context);
        let err = parse_link("<link rev=\"123\"/>", "own:proj", "own-pkg").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // Spaces around `=` and single quotes are the same link.
        let link = parse_link(
            "<link project = 'a:b' package = 'foo'/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert_eq!(
            (link.project, link.package),
            ("a:b".to_string(), "foo".to_string())
        );
        // A plain link pins its target at its baserev.
        let link = parse_link(
            "<link project=\"a:b\" package=\"foo\" baserev=\"7\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert_eq!(link.baserev, Some(RevisionSpec::Rev(7)));
        assert!(!link.branch);
        // A git SHA rev is an unreadable link, not bad input.
        let err = parse_link(
            "<link project=\"a:b\" package=\"foo\" rev=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // An unparsable rev is the same.
        let err = parse_link(
            "<link project=\"a:b\" package=\"foo\" rev=\"abc\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // A file that is not one XML document is unreadable: a
        // `<linkage>` element before the real `<link>` no longer
        // resolves.
        let err = parse_link(
            "<linkage foo=\"bar\"/><link project=\"a:b\" package=\"foo\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // A single-root document that is not a `<link>` is
        // unreadable too, even when it carries project/package
        // attributes: a `<linkage/>` or a package `_meta` is not
        // a link.
        for text in [
            "<linkage project=\"a:b\" package=\"foo\"/>",
            "<package name=\"foo\" project=\"a:b\"/>",
        ] {
            let err = parse_link(text, "own:proj", "own-pkg").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(err.context.contains("not <link>"), "{}", err.context);
        }
    }

    #[test]
    fn target_rev_names_the_pin_it_returns() {
        // The label travels with the pin: a plain link carrying
        // a baserev pins at the baserev, so an error about the
        // target read must say "baserev", never "rev".
        let link = parse_link(
            "<link project=\"a:b\" package=\"foo\" rev=\"9\" baserev=\"7\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert_eq!(link.target_rev().0, Some(&RevisionSpec::Rev(7)));
        assert_eq!(link.target_rev().1, "baserev");
        let link = parse_link(
            "<link project=\"a:b\" package=\"foo\" rev=\"9\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert_eq!(link.target_rev().0, Some(&RevisionSpec::Rev(9)));
        assert_eq!(link.target_rev().1, "rev");
        let link = parse_link(
            "<link project=\"a:b\" package=\"foo\"><patches><branch/></patches></link>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert_eq!(link.target_rev().0, None);
        assert_eq!(link.target_rev().1, "rev");
    }

    #[test]
    fn parse_link_reads_the_branch_patch() {
        let link = parse_link(
            "<link project=\"a:b\" package=\"foo\" baserev=\"1\"><patches><branch/></patches></link>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert!(link.branch);
        let link = parse_link(
            "<link project=\"a:b\" package=\"foo\"/>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert!(!link.branch);
        let link = parse_link(
            "<link project=\"a:b\" package=\"foo\"><patches><branching/></patches></link>",
            "own:proj",
            "own-pkg",
        )
        .unwrap();
        assert!(!link.branch);
    }
    #[test]
    fn parse_link_tolerates_comments_around_the_root() {
        // A `_link` carrying a comment before or after its root is
        // still a link: the old tolerant scanner found `<link>`
        // anyway, and the strict parser only accepts a prolog
        // before the root.
        for text in [
            "<!-- a note --><link project=\"a:b\" package=\"foo\"/>",
            "<link project=\"a:b\" package=\"foo\"/><!-- a note -->",
            "<?xml version=\"1.0\"?><!-- a note --><link project=\"a:b\" package=\"foo\"/><!-- trailing -->",
        ] {
            let link = parse_link(text, "own:proj", "own-pkg").unwrap();
            assert_eq!(link.project, "a:b");
            assert_eq!(link.package, "foo");
        }
        // Misc that is not around the root still fails: a comment
        // around a wrong root, an unterminated comment, junk after
        // the root.
        for text in [
            "<!-- a note --><package name=\"foo\" project=\"a:b\"/>",
            "<!-- unterminated <link project=\"a:b\" package=\"foo\"/>",
            "<link project=\"a:b\" package=\"foo\"/> junk",
        ] {
            assert!(parse_link(text, "own:proj", "own-pkg").is_err());
        }
    }

    #[test]
    fn merge_branch_files_is_three_way() {
        let file = |n: u32, size: u64| LinkFile {
            md5: Some(format!("{n:032}")),
            size: Some(size),
        };
        let local: BTreeMap<String, LinkFile> = [
            ("changed.spec".to_string(), file(2, 20)),
            ("stable.spec".to_string(), file(3, 30)),
            ("added.spec".to_string(), file(4, 40)),
            ("gone.spec".to_string(), file(9, 90)),
        ]
        .into_iter()
        .collect();
        // The base stable.spec carries the same md5 as the
        // local one but a different size: the merge compares
        // md5s only, so the target's newer copy still wins,
        // and a whole-entry comparison would keep the local
        // entry instead.
        let base: BTreeMap<String, LinkFile> = [
            ("changed.spec".to_string(), file(1, 10)),
            ("removed.spec".to_string(), file(5, 50)),
            ("stable.spec".to_string(), file(3, 31)),
            ("gone.spec".to_string(), file(9, 90)),
        ]
        .into_iter()
        .collect();
        let target: BTreeMap<String, LinkFile> = [
            ("changed.spec".to_string(), file(6, 60)),
            ("removed.spec".to_string(), file(5, 50)),
            ("stable.spec".to_string(), file(7, 70)),
            ("target-added.spec".to_string(), file(8, 80)),
        ]
        .into_iter()
        .collect();
        let merged = ObsClient::merge_branch_files(&local, &base, &target);
        // The branch's change and addition win; a file the branch
        // removed is absent even though the target still holds it;
        // an untouched file is the target's newer copy; a file the
        // target added since baserev is the target's.
        assert_eq!(merged.get("changed.spec"), Some(&file(2, 20)));
        assert_eq!(merged.get("added.spec"), Some(&file(4, 40)));
        assert_eq!(merged.get("removed.spec"), None);
        assert_eq!(merged.get("stable.spec"), Some(&file(7, 70)));
        assert_eq!(merged.get("target-added.spec"), Some(&file(8, 80)));
        // Unchanged by the branch and gone from the target: absent.
        assert_eq!(merged.get("gone.spec"), None);
    }

    #[test]
    fn resolve_link_target_returns_none_without_linkinfo() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            "<directory><entry name=\"foo.spec\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .resolve_link_target("openSUSE:Factory", "foo", None)
                .unwrap()
                .is_none()
        );
        // No linkinfo, so no _link read: only the listing.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn resolve_link_target_cross_checks_the_link_file() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                DIRECTORY_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_link",
                "<link project=\"home:Admin\" package=\"foo\" baserev=\"7\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let link = client
            .resolve_link_target("openSUSE:Factory", "foo", None)
            .unwrap()
            .expect("a link");
        assert_eq!(link.project, "home:Admin");
        assert_eq!(link.package, "foo");
        assert_eq!(link.baserev, Some(RevisionSpec::Rev(7)));
        assert!(!link.branch);
    }

    #[test]
    fn resolve_link_target_errors_on_disagreement() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                DIRECTORY_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_link",
                "<link project=\"home:Other\" package=\"foo\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .resolve_link_target("openSUSE:Factory", "foo", None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("moved under the read"),
            "err: {err}"
        );
    }

    #[test]
    fn resolve_link_target_coords_survives_an_unparsable_pin() {
        // A `_link` with a valid target but an unparsable `rev`
        // fails the full resolution, yet the coordinates-only read
        // still returns the target: callers that only need the
        // coordinates must not fail on a pin they never read.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                DIRECTORY_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_link",
                "<link project=\"home:Admin\" package=\"foo\" rev=\"bogus\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .resolve_link_target("openSUSE:Factory", "foo", None)
                .is_err()
        );
        let coords = client
            .resolve_link_target_coords("openSUSE:Factory", "foo")
            .unwrap()
            .expect("coordinates");
        assert_eq!(coords, ("home:Admin".to_string(), "foo".to_string()));
    }

    #[test]
    fn resolve_link_target_errors_when_the_link_file_is_missing() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                DIRECTORY_FIXTURE,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_link",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .resolve_link_target("openSUSE:Factory", "foo", None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("moved under the read"),
            "err: {err}"
        );
    }
}
