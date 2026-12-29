//! The maintained Leap package set: every package maintained
//! for one git-maintained Leap release, with the component
//! project each package lives in.
//!
//! No OBS attribute records this set: `maintained_instances`
//! returns no instance for a Leap package — no project
//! carrying `OBS:Maintained` holds one, and the Leap/SLE
//! update projects carry no such attribute — and listing a
//! git-backed component project (`openSUSE:Leap:16.0`,
//! `openSUSE:Backports:SLE-16.0`, `SUSE:SLFO:1.2`) returns an
//! empty package list while the packages read fine one by
//! one. What records the set is the composition the server
//! itself stores:
//!
//! - the Leap project's meta names its own scmsync repo and
//!   branch (`openSUSE/Leap#leap-16.0`) and, in the `standard`
//!   repository's paths, the component projects the release
//!   is composed from (`openSUSE:Backports:SLE-16.0`,
//!   `SUSE:SLFO:1.2`);
//! - each component project's meta names its scmsync repo
//!   and maintained branch (`products/PackageHub#leap-16.0`,
//!   `products/SLFO#slfo-1.2`);
//! - each component repo's tree at that branch holds one
//!   submodule (`commit`) entry per package, beside meta
//!   entries (`patchinfo.*`, `00*`/`_*` meta packages,
//!   `.gitea`, `0Backports`) and the proven config blobs.
//!
//! The SLFO component is the SLE-maintained part of the
//! release: a row there is maintained for the release, and
//! whether the community route may file for it is the
//! separate `sle_membership` verdict, not this read. The
//! NonFree addon project is not in the `standard` paths and
//! is not part of this set.
//!
//! Fail-closed throughout: a release whose Leap project
//! records no scmsync (the OBS-incident releases, e.g.
//! 15.6 — no longer in the maintenance project's maintained
//! list either) has no proven maintained set here and is an
//! error, never a guessed composition. A missing or
//! duplicated `standard` repository, a composition path
//! naming another repository, a component whose scmsync
//! names no maintained branch (a commit pin with no
//! `trackingbranch`), a credentialed scmsync URL, a
//! scmsync URL on another Gitea host, an empty component,
//! a tree entry of an unrecognized kind or with a mode
//! that does not match its kind, a package-shaped tree or
//! blob entry (a package stored as a directory or file
//! would be silently missed), or a submodule entry whose
//! name is not a package name is likewise an error, never
//! a partial set. One meta shape classifies every entry
//! kind, so a meta name is excluded as a submodule and
//! exempt as a directory or blob, and a package name is a
//! row as a submodule and an error in any other kind. The
//! proven config names are narrower: exempt as the blobs
//! the live trees carry, an error as a submodule or
//! directory — never a package row, and never silently
//! excluded either, so a package that ever took such a
//! name fails loudly instead of vanishing from the set. A
//! bare `patchinfo` is exempt in no kind, blob included:
//! the meta shape is `patchinfo.*`, and the dotless name
//! is unproven as submodule, directory, and blob alike.
//! The tree read is the strict paged read
//! ([`GiteaClient::repo_tree_complete`]): a truncated or
//! short listing errors instead of returning the entries
//! so far. Components are read one by one, so the set is
//! no atomic snapshot: once every tree is in, the Leap
//! composition meta, every component meta, and every
//! component branch head are re-read, and any of them
//! moving during the read discards the whole set instead
//! of returning a mix of two states as one. The read
//! retries from scratch at most
//! [`MAX_SNAPSHOT_ATTEMPTS`] attempts in total and
//! refuses when the record moves on every attempt; a
//! caller wanting another try re-runs the read.

use crate::error::{ErrorKind, GeectlError};
use crate::gitea::{GiteaClient, ScmsyncRef, parse_scmsync_url, scmsync_ref};
use crate::obs::{ObsClient, ProjectMeta};
use crate::url::{normalize_authority, sanitize_url_for_error, url_has_credentials};

/// The most component projects one release composition may
/// name, the Leap project itself included. The live shape
/// is three; a composition naming more is a shape this read
/// has not validated and fails closed instead of enumerating
/// an unbounded project list.
const MAX_COMPONENTS: usize = 8;

/// The most attempts one maintained-set read makes when
/// the composition meta, a component meta, or a component
/// branch head moves during the read: the initial read
/// plus two retries, each re-reading the composition,
/// the component metas, and the trees from scratch.
/// Movement on every attempt refuses the set instead of
/// retrying without bound against a record that will not
/// stand still.
pub const MAX_SNAPSHOT_ATTEMPTS: usize = 3;

/// One attempt's outcome: the set, a refusal that is not
/// movement (returned at once), or movement during the
/// read (retried within [`MAX_SNAPSHOT_ATTEMPTS`], then
/// refused naming the movement). The movement arm carries
/// the description only; the bound is stated once, where
/// the attempts run out.
enum SnapshotRead {
    Moved(String),
    Failed(GeectlError),
}

impl From<GeectlError> for SnapshotRead {
    fn from(error: GeectlError) -> Self {
        SnapshotRead::Failed(error)
    }
}

/// One maintained package and the component project it
/// lives in. The same package name may appear once per
/// component that carries it; the rows are not merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintainedLeapPackage {
    /// The component project carrying the package.
    pub project: String,
    /// The package name.
    pub package: String,
}

/// One component project of a Leap release composition and
/// the repo record its package set was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintainedLeapComponent {
    /// The component project.
    pub project: String,
    /// The scmsync repo (`owner/repo`) the project meta
    /// records.
    pub repo: String,
    /// The maintained branch the project meta records.
    pub branch: String,
    /// The branch head the tree was read at.
    pub head: String,
    /// How many maintained packages the component carries.
    pub packages: usize,
}

/// The maintained package set of one Leap release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintainedLeapSet {
    /// The Leap release (`16.0`).
    pub release: String,
    /// The Leap project (`openSUSE:Leap:16.0`).
    pub project: String,
    /// The component projects, the Leap project first, then
    /// the composition paths in meta order.
    pub components: Vec<MaintainedLeapComponent>,
    /// Every maintained package, sorted by project then
    /// package.
    pub packages: Vec<MaintainedLeapPackage>,
}

/// The maintained-Leap-set reader: the OBS client reads the
/// project metas that record the composition, the Gitea
/// client reads the component repo trees that record the
/// packages. Both are required; neither arm degrades to a
/// partial set.
pub struct LeapMaintenanceClient<'a> {
    obs: &'a ObsClient<'a>,
    gitea: &'a GiteaClient<'a>,
}

impl<'a> LeapMaintenanceClient<'a> {
    /// A reader over the two clients.
    pub fn new(obs: &'a ObsClient<'a>, gitea: &'a GiteaClient<'a>) -> Self {
        LeapMaintenanceClient { obs, gitea }
    }

    /// The maintained package set of Leap `release`
    /// (`16.0`): the composition the Leap project's meta
    /// records, read component by component. See the module
    /// docs for the record this reads and the shapes that
    /// fail closed. A composition meta, component meta, or
    /// branch head moving during the read retries the whole
    /// read, at most [`MAX_SNAPSHOT_ATTEMPTS`] attempts in
    /// total; movement on every attempt is an error, never
    /// a set mixed from two states.
    pub fn maintained_packages(&self, release: &str) -> Result<MaintainedLeapSet, GeectlError> {
        validate_leap_release(release)?;
        let mut moved = String::new();
        for _ in 0..MAX_SNAPSHOT_ATTEMPTS {
            match self.maintained_packages_once(release) {
                Ok(set) => return Ok(set),
                Err(SnapshotRead::Moved(description)) => moved = description,
                Err(SnapshotRead::Failed(error)) => return Err(error),
            }
        }
        Err(malformed(format!(
            "{moved}: refusing a set mixed from two states after {MAX_SNAPSHOT_ATTEMPTS} attempts, retry the read"
        )))
    }

    /// One maintained-set attempt: read the composition,
    /// every component meta, and every component tree, then
    /// re-read the composition meta, the component metas,
    /// and the branch heads and report any movement for
    /// the bounded retry in
    /// [`LeapMaintenanceClient::maintained_packages`].
    fn maintained_packages_once(&self, release: &str) -> Result<MaintainedLeapSet, SnapshotRead> {
        let leap_project = format!("openSUSE:Leap:{release}");
        let leap_meta = self.obs.project_meta(&leap_project)?;
        let component_projects = composition(&leap_project, &leap_meta)?;
        let mut metas = Vec::with_capacity(component_projects.len());
        let mut components = Vec::with_capacity(component_projects.len());
        let mut packages = Vec::new();
        for project in &component_projects {
            let meta = if *project == leap_project {
                leap_meta.clone()
            } else {
                self.obs.project_meta(project)?
            };
            let (component, rows) = self.component_packages(project, &meta)?;
            metas.push(meta);
            components.push(component);
            packages.extend(rows);
        }
        // No atomic snapshot across components: a composition
        // or component meta, or a branch, that moved while
        // later components were read makes the rows a mix of
        // two states. Re-read the metas and every head (the
        // heads last, as the most volatile record) and report
        // a moved one for the bounded retry. Only the fields
        // this read consumes are compared — the composition
        // paths and each meta's scmsync — so an unrelated meta
        // edit (a title, a role) is not movement.
        let reread_leap_meta = self.obs.project_meta(&leap_project)?;
        // A re-read composition that no longer parses as one
        // moved away from the composition just read; the
        // retry surfaces the shape itself if it stands.
        let reread_composition = composition(&leap_project, &reread_leap_meta).map_err(|_| {
            SnapshotRead::Moved(format!(
                "the {leap_project} composition meta moved during the maintained-set read"
            ))
        })?;
        if reread_composition != component_projects || reread_leap_meta.scmsync != leap_meta.scmsync
        {
            return Err(SnapshotRead::Moved(format!(
                "the {leap_project} composition meta moved during the maintained-set read"
            )));
        }
        for (project, meta) in component_projects.iter().zip(&metas) {
            if *project == leap_project {
                continue;
            }
            let reread_meta = self.obs.project_meta(project)?;
            if reread_meta.name != meta.name || reread_meta.scmsync != meta.scmsync {
                return Err(SnapshotRead::Moved(format!(
                    "the {project} meta moved during the maintained-set read"
                )));
            }
        }
        for component in &components {
            let Some((owner, repo)) = component.repo.split_once('/') else {
                return Err(SnapshotRead::Failed(malformed(format!(
                    "unexpected component repo {:?} for {}: not an owner/repo pair",
                    component.repo, component.project
                ))));
            };
            let head = self.gitea.branch_head(owner, repo, &component.branch)?;
            if head != component.head {
                return Err(SnapshotRead::Moved(format!(
                    "{} branch {} moved during the maintained-set read ({} -> {head})",
                    component.project, component.branch, component.head
                )));
            }
        }
        packages.sort_by(|a, b| (&a.project, &a.package).cmp(&(&b.project, &b.package)));
        Ok(MaintainedLeapSet {
            release: release.to_string(),
            project: leap_project,
            components,
            packages,
        })
    }

    /// One component's maintained packages: the submodule
    /// entries of its scmsync repo tree at the maintained
    /// branch its meta records.
    fn component_packages(
        &self,
        project: &str,
        meta: &ProjectMeta,
    ) -> Result<(MaintainedLeapComponent, Vec<MaintainedLeapPackage>), GeectlError> {
        if meta.name != project {
            return Err(malformed(format!(
                "unexpected project meta for {project}: it names {:?}",
                meta.name
            )));
        }
        let Some(scmsync) = meta.scmsync.as_deref() else {
            return Err(malformed(format!(
                "{project} records no scmsync repo: no maintained package set is proven for it"
            )));
        };
        // Refused before the parse, like `validate_meta_scmsync`:
        // the parser strips userinfo, so a credentialed scmsync
        // would otherwise be silently accepted.
        if url_has_credentials(scmsync) {
            return Err(malformed(format!(
                "{project} records a scmsync URL carrying credentials: {}; a scmsync URL must not embed userinfo or a credential query value",
                sanitize_url_for_error(scmsync)
            )));
        }
        let parsed = parse_scmsync_url(scmsync)?;
        let scheme = if self.gitea.base_url().starts_with("https://") {
            "https"
        } else {
            "http"
        };
        if !parsed
            .authority
            .eq_ignore_ascii_case(&normalize_authority(self.gitea.authority(), scheme))
        {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "the scmsync URL {:?} recorded for {project} is on another Gitea host; this client is configured for {}",
                    sanitize_url_for_error(scmsync),
                    self.gitea.base_url()
                ),
            ));
        }
        // The branch/pin duality is `scmsync_ref`'s, decided
        // once in the shared layer: a fragment naming a branch
        // is the maintained branch; a fragment pinning a commit
        // (full or abbreviated) reads through its tracking
        // branch and is never sent to the branch read as a
        // branch name; a pin with no tracking branch and a
        // scmsync naming no branch at all prove no maintained
        // branch.
        let branch = match scmsync_ref(&parsed) {
            ScmsyncRef::Branch(branch) => branch,
            ScmsyncRef::ShaPin {
                tracking: Some(branch),
            } => branch,
            ScmsyncRef::ShaPin { tracking: None } => {
                return Err(malformed(format!(
                    "{project} records a scmsync commit pin with no tracking branch, so no maintained branch is proven: {}",
                    sanitize_url_for_error(scmsync)
                )));
            }
            ScmsyncRef::Unnamed => {
                return Err(malformed(format!(
                    "{project} records a scmsync repo with no maintained branch: {}",
                    sanitize_url_for_error(scmsync)
                )));
            }
        };
        let head = self
            .gitea
            .branch_head(&parsed.owner, &parsed.repo, &branch)?;
        let tree = self
            .gitea
            .repo_tree_complete(&parsed.owner, &parsed.repo, &head, false)?;
        let mut rows = Vec::new();
        for entry in &tree.entries {
            // The tree read is non-recursive: every entry is a
            // top-level name, so a path carrying a slash is a
            // malformed listing, never a meta entry to exempt
            // by its prefix.
            if entry.path.contains('/') {
                return Err(malformed(format!(
                    "unexpected nested entry {:?} in the {}/{} tree of {project}: the maintained set cannot be judged from it",
                    entry.path, parsed.owner, parsed.repo
                )));
            }
            // The mode must match the kind, as the exact
            // strings the server emits: a submodule is
            // `160000`, a directory `040000`, a config file
            // `100644`. Anything else — an executable or
            // symlinked blob, a kind/mode mismatch, or a
            // format drift to the unpadded git spelling
            // (`40000`, `644`) — is a shape this read has
            // not validated and refuses loudly rather than
            // guessing the mapping.
            let expected_mode = match entry.entry_type.as_str() {
                "commit" => "160000",
                "tree" => "040000",
                "blob" => "100644",
                other => {
                    return Err(malformed(format!(
                        "unexpected {other:?} entry {:?} in the {}/{} tree of {project}: the maintained set cannot be judged from it",
                        entry.path, parsed.owner, parsed.repo
                    )));
                }
            };
            if entry.mode != expected_mode {
                return Err(malformed(format!(
                    "unexpected {} entry {:?} with mode {:?} in the {}/{} tree of {project}: the maintained set cannot be judged from it",
                    entry.entry_type, entry.path, entry.mode, parsed.owner, parsed.repo
                )));
            }
            match entry.entry_type.as_str() {
                // Meta entries are never maintained packages
                // to sweep, in any entry kind: the one meta
                // shape below, for submodules and directories
                // alike.
                "commit" if is_meta_entry(&entry.path) => {}
                // A proven config name (or a bare `patchinfo`)
                // as a submodule is unproven: refusing keeps
                // it from becoming a package row without
                // silently excluding a package of that name.
                "commit" | "tree" if is_config_name(&entry.path) => {
                    return Err(malformed(format!(
                        "unexpected {} entry {:?} in the {}/{} tree of {project}: a config name in this kind is unproven, the maintained set cannot be judged from it",
                        entry.entry_type, entry.path, parsed.owner, parsed.repo
                    )));
                }
                "commit" => {
                    if !valid_package_name(&entry.path) {
                        return Err(malformed(format!(
                            "unexpected package entry {:?} in the {}/{} tree of {project}: not a package name",
                            entry.path, parsed.owner, parsed.repo
                        )));
                    }
                    rows.push(MaintainedLeapPackage {
                        project: project.to_string(),
                        package: entry.path.clone(),
                    });
                }
                "tree" if is_meta_entry(&entry.path) => {}
                "blob" if is_config_blob(&entry.path) => {}
                // A package-shaped directory or file: reading
                // past it would silently drop that package
                // from the set.
                other => {
                    return Err(malformed(format!(
                        "unexpected {other:?} entry {:?} in the {}/{} tree of {project}: the maintained set cannot be judged from it",
                        entry.path, parsed.owner, parsed.repo
                    )));
                }
            }
        }
        if rows.is_empty() {
            return Err(malformed(format!(
                "{project} carries no maintained packages in its {}/{} tree at {branch}: an empty component is not a maintained set",
                parsed.owner, parsed.repo
            )));
        }
        let component = MaintainedLeapComponent {
            project: project.to_string(),
            repo: format!("{}/{}", parsed.owner, parsed.repo),
            branch,
            head,
            packages: rows.len(),
        };
        Ok((component, rows))
    }
}

/// The component projects of a Leap release, from the Leap
/// project's own meta: the Leap project first, then the
/// `standard` repository's path projects in meta order.
fn composition(leap_project: &str, meta: &ProjectMeta) -> Result<Vec<String>, GeectlError> {
    if meta.name != leap_project {
        return Err(malformed(format!(
            "unexpected project meta for {leap_project}: it names {:?}",
            meta.name
        )));
    }
    if meta.scmsync.is_none() {
        return Err(malformed(format!(
            "{leap_project} records no scmsync repo: it is not a git-maintained release and no maintained package set is proven for it"
        )));
    }
    let mut standard = meta
        .repositories
        .iter()
        .filter(|repository| repository.name == "standard");
    let Some(repository) = standard.next() else {
        return Err(malformed(format!(
            "{leap_project} records no standard repository: its composition is unproven"
        )));
    };
    if standard.next().is_some() {
        return Err(malformed(format!(
            "{leap_project} records more than one standard repository: its composition is unproven"
        )));
    }
    if repository.paths.is_empty() {
        return Err(malformed(format!(
            "{leap_project} records no composition paths in its standard repository: the Leap project alone is not the maintained set"
        )));
    }
    let mut projects = vec![leap_project.to_string()];
    for (project, path_repository) in &repository.paths {
        if path_repository != "standard" {
            return Err(malformed(format!(
                "{leap_project} composes from {project} repository {path_repository:?}, not standard: that composition shape is unproven"
            )));
        }
        if projects.contains(project) {
            return Err(malformed(format!(
                "{leap_project} composes from {project} more than once: its composition is unproven"
            )));
        }
        projects.push(project.clone());
    }
    if projects.len() > MAX_COMPONENTS {
        return Err(malformed(format!(
            "{leap_project} composes from {} component projects, more than the {MAX_COMPONENTS} this read proves: refusing an unbounded composition",
            projects.len()
        )));
    }
    Ok(projects)
}

/// Validate a Leap release version before any credential
/// resolution or read: the CLI leaf calls this first, so a
/// bad release is `InvalidInput` with or without
/// credentials configured.
pub(crate) fn validate_leap_release(release: &str) -> Result<(), GeectlError> {
    if valid_leap_release(release) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid Leap release: {release:?} (expected a version like 16.0)"),
        ))
    }
}

/// A Leap release version (`16.0`): digits, one dot, digits,
/// neither side carrying a leading zero (`016.0` and `16.00`
/// name no Leap project and refuse here instead of failing
/// the project lookup; a single `0` side is not a leading
/// zero).
fn valid_leap_release(release: &str) -> bool {
    let Some((major, minor)) = release.split_once('.') else {
        return false;
    };
    let side = |part: &str| {
        !part.is_empty()
            && part.len() <= 3
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    };
    side(major) && side(minor)
}

/// A meta entry in a component project repo, in any entry
/// kind: the patchinfo packages, the `00*`/`_*` meta
/// packages (`000release-packages`, `_config`), the
/// `.gitea` config directory, and `0Backports`. The one
/// shape for submodule exclusion and directory exemption
/// alike — a single leading `0` is a package (`0ad`), not
/// meta, and no other dot-entry is exempt. The `00*`/`_*`
/// exclusion is the OBS meta convention itself, the same
/// shape upstream accepts before the SLE block: a package
/// taking a `00*` name would be meta by that convention
/// everywhere, not a maintained package this read drops.
fn is_meta_entry(path: &str) -> bool {
    path.starts_with("patchinfo.")
        || path.starts_with("00")
        || path.starts_with('_')
        || matches!(path, ".gitea" | "0Backports")
}

/// A proven config name in a component project repo: one of
/// the config files the live component trees carry beside
/// the package submodules, or a bare `patchinfo` (the meta
/// shape is `patchinfo.*`; the dotless name is proven in no
/// kind). The config files are exempt as blobs only; as a
/// submodule or directory every name here errors, never a
/// package row and never silently excluded.
fn is_config_name(path: &str) -> bool {
    matches!(
        path,
        ".gitattributes"
            | ".gitignore"
            | ".gitmodules"
            | "README.md"
            | "failed_package"
            | "patchinfo"
            | "staging.config"
            | "whitelist_maintainership.json"
            | "workflow.config"
    )
}

/// A proven config blob in a component project repo: a meta
/// entry, or one of the config names. Any other blob is
/// package-shaped and errors instead of being silently
/// dropped. A bare `patchinfo` blob is not exempt either:
/// it errors here like every other kind.
fn is_config_blob(path: &str) -> bool {
    is_meta_entry(path) || (is_config_name(path) && path != "patchinfo")
}

/// A package name as the component trees carry it: an
/// alphanumeric first character, then alphanumerics and
/// `-`, `_`, `.`, `+`. No colon (a project name, not a
/// package), no leading dot or sign, a dot flanked by
/// alphanumerics on both sides (`python3.11` is a name;
/// `a.`, `a..b`, `a.+b`, and `a-.b` are not shapes the live
/// trees carry), and no trailing `-` or `_`. A trailing
/// `+` is a live shape (`gtk+`, `gcc-c++`), so `a+` stays
/// valid beside them.
fn valid_package_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
        && !name.ends_with(['-', '_'])
        && bytes.iter().enumerate().all(|(index, byte)| {
            *byte != b'.'
                || (index > 0
                    && bytes[index - 1].is_ascii_alphanumeric()
                    && bytes
                        .get(index + 1)
                        .is_some_and(|next| next.is_ascii_alphanumeric()))
        })
}

fn malformed(message: String) -> GeectlError {
    GeectlError::new(ErrorKind::ServerError, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::http::HttpClient;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    const HEAD: &str = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
    const TREE_SHA: &str = "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d";

    fn leap_meta() -> &'static str {
        "<project name=\"openSUSE:Leap:16.0\">\
         <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
         <repository name=\"standard\"><arch>x86_64</arch>\
         <path project=\"openSUSE:Backports:SLE-16.0\" repository=\"standard\"/>\
         <path project=\"SUSE:SLFO:1.2\" repository=\"standard\"/>\
         </repository></project>"
    }

    fn component_meta(project: &str, scmsync: &str) -> String {
        format!("<project name=\"{project}\"><scmsync>{scmsync}</scmsync></project>")
    }

    fn branch_json(name: &str) -> String {
        format!(
            r#"{{"name": "{name}", "commit": {{"id": "{HEAD}", "message": "head"}}, "protected": true}}"#
        )
    }

    fn tree_json(entries: &[(&str, &str)]) -> String {
        let entries: Vec<(&str, &str, &str)> = entries
            .iter()
            .map(|(path, kind)| {
                let mode = match *kind {
                    "commit" => "160000",
                    "blob" => "100644",
                    _ => "040000",
                };
                (*path, *kind, mode)
            })
            .collect();
        tree_json_with_modes(&entries)
    }

    fn tree_json_with_modes(entries: &[(&str, &str, &str)]) -> String {
        let entries: Vec<String> = entries
            .iter()
            .map(|(path, kind, mode)| {
                format!(
                    r#"{{"path": "{path}", "mode": "{mode}", "type": "{kind}", "size": 0, "sha": "{TREE_SHA}"}}"#
                )
            })
            .collect();
        format!(
            r#"{{"sha": "{TREE_SHA}", "tree": [{}], "truncated": false, "total_count": {}}}"#,
            entries.join(","),
            entries.len()
        )
    }

    /// The live shape in miniature: Leap + Backports + SLFO
    /// components, meta entries beside the packages, one
    /// package name carried by two components.
    fn http_with_set() -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta",
                leap_meta(),
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/_meta",
                &component_meta(
                    "openSUSE:Backports:SLE-16.0",
                    "https://src.opensuse.org/products/PackageHub#leap-16.0",
                ),
            )
            .with_get(
                "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta",
                &component_meta(
                    "SUSE:SLFO:1.2",
                    "https://src.opensuse.org/products/SLFO#slfo-1.2",
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/branches/leap-16.0",
                &branch_json("leap-16.0"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/products/PackageHub/branches/leap-16.0",
                &branch_json("leap-16.0"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/products/SLFO/branches/slfo-1.2",
                &branch_json("slfo-1.2"),
            )
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json(&[
                    (".gitea", "tree"),
                    ("000release-packages", "tree"),
                    ("_config", "blob"),
                    ("branding-openSUSE", "commit"),
                    ("patchinfo.ga", "tree"),
                    ("shared-pkg", "commit"),
                ]),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/products/PackageHub/git/trees/{HEAD}"
                ),
                &tree_json(&[
                    ("0Backports", "tree"),
                    ("community-pkg", "commit"),
                    ("shared-pkg", "commit"),
                ]),
            )
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/products/SLFO/git/trees/{HEAD}"),
                &tree_json(&[
                    ("bash", "commit"),
                    ("failed_package", "blob"),
                    ("patchinfo.20251006123844251143.1", "tree"),
                    ("vim", "commit"),
                ]),
            )
    }

    fn client<'a>(http: &'a dyn HttpClient) -> (ObsClient<'a>, GiteaClient<'a>) {
        (
            ObsClient::with_credentials(http, basic_credentials()).unwrap(),
            GiteaClient::new(
                http,
                Credentials::Bearer {
                    token: "test-token".into(),
                },
            )
            .unwrap(),
        )
    }

    /// How many GETs of `url` the fake answered: the
    /// attempt count a snapshot pin asserts on.
    fn get_reads(http: &FakeHttp, url: &str) -> usize {
        http.get_calls()
            .iter()
            .filter(|(called, _)| called == url)
            .count()
    }

    #[test]
    fn maintained_packages_reads_the_recorded_composition() {
        let http = http_with_set();
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert_eq!(set.release, "16.0");
        assert_eq!(set.project, "openSUSE:Leap:16.0");
        let components: Vec<(&str, &str, &str, usize)> = set
            .components
            .iter()
            .map(|component| {
                (
                    component.project.as_str(),
                    component.repo.as_str(),
                    component.branch.as_str(),
                    component.packages,
                )
            })
            .collect();
        assert_eq!(
            components,
            vec![
                ("openSUSE:Leap:16.0", "openSUSE/Leap", "leap-16.0", 2),
                (
                    "openSUSE:Backports:SLE-16.0",
                    "products/PackageHub",
                    "leap-16.0",
                    2
                ),
                ("SUSE:SLFO:1.2", "products/SLFO", "slfo-1.2", 2),
            ]
        );
        assert!(set.components.iter().all(|c| c.head == HEAD));
        let rows: Vec<(&str, &str)> = set
            .packages
            .iter()
            .map(|row| (row.project.as_str(), row.package.as_str()))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("SUSE:SLFO:1.2", "bash"),
                ("SUSE:SLFO:1.2", "vim"),
                ("openSUSE:Backports:SLE-16.0", "community-pkg"),
                ("openSUSE:Backports:SLE-16.0", "shared-pkg"),
                ("openSUSE:Leap:16.0", "branding-openSUSE"),
                ("openSUSE:Leap:16.0", "shared-pkg"),
            ]
        );
    }

    #[test]
    fn maintained_packages_rejects_a_bad_release_before_any_read() {
        let http = FakeHttp::new();
        let (obs, gitea) = client(&http);
        for release in [
            "",
            "16",
            "leap-16.0",
            "16.0.1",
            "16.x",
            "../16.0",
            // Leading zeros name no Leap project: refused up
            // front instead of failing the project lookup.
            "016.0",
            "16.00",
            "016.00",
        ] {
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages(release)
                .expect_err("a bad release must not read");
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{release:?}");
        }
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn maintained_packages_refuses_a_release_without_scmsync() {
        // The OBS-incident shape (Leap 15.6): no scmsync on
        // the Leap project, so no maintained set is proven.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Leap:15.6/_meta",
            "<project name=\"openSUSE:Leap:15.6\">\
             <repository name=\"standard\">\
             <path project=\"openSUSE:Backports:SLE-15-SP6\" repository=\"standard\"/>\
             </repository></project>",
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("15.6")
            .expect_err("an unproven composition must fail closed");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("no scmsync"), "{err}");
    }

    #[test]
    fn maintained_packages_refuses_an_empty_composition() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta",
            "<project name=\"openSUSE:Leap:16.0\">\
             <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
             <repository name=\"standard\"><arch>x86_64</arch></repository></project>",
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("the Leap project alone is not the maintained set");
        assert!(err.to_string().contains("no composition paths"), "{err}");
    }

    #[test]
    fn maintained_packages_refuses_a_nonstandard_composition_path() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta",
            "<project name=\"openSUSE:Leap:16.0\">\
             <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
             <repository name=\"standard\">\
             <path project=\"SUSE:SLE-15-SP6:GA\" repository=\"pool\"/>\
             </repository></project>",
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a pool composition is unproven");
        assert!(err.to_string().contains("not standard"), "{err}");
    }

    #[test]
    fn maintained_packages_refuses_an_empty_component() {
        let http = http_with_set().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/products/SLFO/git/trees/{HEAD}"),
            &tree_json(&[("patchinfo.ga", "tree"), ("_config", "blob")]),
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("an empty component must fail closed");
        assert!(err.to_string().contains("no maintained packages"), "{err}");
    }

    #[test]
    fn maintained_packages_refuses_a_package_shaped_tree_entry() {
        let http = http_with_set().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
            &tree_json(&[("branding-openSUSE", "commit"), ("in-repo-pkg", "tree")]),
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a directory package must not be silently dropped");
        assert!(err.to_string().contains("in-repo-pkg"), "{err}");
    }

    #[test]
    fn maintained_packages_refuses_a_component_without_a_branch() {
        let http = http_with_set().with_get(
            "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta",
            &component_meta("SUSE:SLFO:1.2", "https://src.opensuse.org/products/SLFO"),
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a branchless component must fail closed");
        assert!(err.to_string().contains("no maintained branch"), "{err}");
    }

    #[test]
    fn maintained_packages_refuses_a_scmsync_on_another_host() {
        let http = http_with_set().with_get(
            "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta",
            &component_meta(
                "SUSE:SLFO:1.2",
                "https://git.example.com/products/SLFO#slfo-1.2",
            ),
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("another host must fail closed");
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn maintained_packages_excludes_meta_entries_in_every_entry_kind() {
        // One meta shape for every arm: a meta name is never a
        // package row as a submodule and never package-shaped
        // as a directory.
        let http = http_with_set()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json(&[
                    (".gitea", "commit"),
                    ("0Backports", "commit"),
                    ("00Meta", "commit"),
                    ("_config", "commit"),
                    ("branding-openSUSE", "commit"),
                    ("patchinfo.ga", "commit"),
                ]),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/products/PackageHub/git/trees/{HEAD}"
                ),
                &tree_json(&[
                    (".gitea", "tree"),
                    ("0Backports", "tree"),
                    ("000release-packages", "tree"),
                    ("_meta", "tree"),
                    ("community-pkg", "commit"),
                    ("patchinfo.ga", "tree"),
                ]),
            );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        let rows: Vec<(&str, &str)> = set
            .packages
            .iter()
            .filter(|row| row.project != "SUSE:SLFO:1.2")
            .map(|row| (row.project.as_str(), row.package.as_str()))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("openSUSE:Backports:SLE-16.0", "community-pkg"),
                ("openSUSE:Leap:16.0", "branding-openSUSE"),
            ]
        );
    }

    #[test]
    fn maintained_packages_refuses_a_zero_prefixed_package_tree() {
        // `0ad` is a package, not meta: as a directory it must
        // error instead of being silently dropped, and as a
        // submodule it is a row.
        let leap_tree =
            format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}");
        let http = http_with_set().with_get(
            &leap_tree,
            &tree_json(&[("0ad", "tree"), ("branding-openSUSE", "commit")]),
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a directory package must not be silently dropped");
        assert!(err.to_string().contains("0ad"), "{err}");

        let http = http_with_set().with_get(
            &leap_tree,
            &tree_json(&[("0ad", "commit"), ("branding-openSUSE", "commit")]),
        );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert!(
            set.packages
                .iter()
                .any(|row| row.project == "openSUSE:Leap:16.0" && row.package == "0ad"),
            "{:?}",
            set.packages
        );
    }

    #[test]
    fn maintained_packages_refuses_a_nested_tree_entry() {
        // The tree read is non-recursive, so a path carrying
        // a slash is a malformed listing: a meta-shaped
        // prefix must not silently exempt it.
        for (path, kind) in [
            ("patchinfo.x/y", "tree"),
            ("_x/y", "commit"),
            ("00x/y", "blob"),
            ("foo/bar", "commit"),
        ] {
            let http = http_with_set().with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json(&[("branding-openSUSE", "commit"), (path, kind)]),
            );
            let (obs, gitea) = client(&http);
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages("16.0")
                .expect_err("a nested tree entry must fail closed");
            assert!(err.to_string().contains(path), "{err}");
        }
        // A trailing or doubled dot is no package name the
        // live trees carry.
        for package in ["a.", "a..b"] {
            let http = http_with_set().with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json(&[("branding-openSUSE", "commit"), (package, "commit")]),
            );
            let (obs, gitea) = client(&http);
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages("16.0")
                .expect_err("a dotted package name must fail closed");
            assert!(err.to_string().contains(package), "{err}");
        }
    }

    #[test]
    fn maintained_packages_refuses_a_package_shaped_blob() {
        // Only the proven config blobs ride beside the package
        // submodules; any other blob could be a package stored
        // as a file and must not be silently dropped.
        for blob in ["bash", "foo.config", "notes.txt"] {
            let http = http_with_set().with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json(&[("branding-openSUSE", "commit"), (blob, "blob")]),
            );
            let (obs, gitea) = client(&http);
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages("16.0")
                .expect_err("a package-shaped blob must fail closed");
            assert!(err.to_string().contains(blob), "{err}");
        }
    }

    #[test]
    fn maintained_packages_ignores_the_proven_config_blobs() {
        let http = http_with_set().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
            &tree_json(&[
                (".gitattributes", "blob"),
                (".gitignore", "blob"),
                (".gitmodules", "blob"),
                ("000-README.txt", "blob"),
                ("README.md", "blob"),
                ("_config", "blob"),
                ("_maintainership.json", "blob"),
                ("_pbuild", "blob"),
                ("branding-openSUSE", "commit"),
                ("failed_package", "blob"),
                ("staging.config", "blob"),
                ("whitelist_maintainership.json", "blob"),
                ("workflow.config", "blob"),
            ]),
        );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert_eq!(set.components[0].packages, 1);
    }

    #[test]
    fn maintained_packages_refuses_non_package_commit_names() {
        for name in ["foo:bar", ".foo", "-foo", "+foo"] {
            let http = http_with_set().with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json(&[("branding-openSUSE", "commit"), (name, "commit")]),
            );
            let (obs, gitea) = client(&http);
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages("16.0")
                .expect_err("a non-package name must not become a row");
            assert!(err.to_string().contains(name), "{err}");
        }
    }

    #[test]
    fn maintained_packages_refuses_an_entry_mode_mismatch() {
        for (path, kind, mode) in [
            ("branding-openSUSE", "commit", "040000"),
            ("patchinfo.ga", "tree", "160000"),
            ("_config", "blob", "100755"),
            ("_config", "blob", "120000"),
        ] {
            let http = http_with_set().with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json_with_modes(&[
                    ("branding-openSUSE", "commit", "160000"),
                    (path, kind, mode),
                ]),
            );
            let (obs, gitea) = client(&http);
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages("16.0")
                .expect_err("a mode/type mismatch must fail closed");
            assert!(err.to_string().contains(path), "{err}");
        }
    }

    #[test]
    fn maintained_packages_reads_the_tracking_branch_of_a_pinned_scmsync() {
        // The fragment pins a commit; the tracking branch is
        // the maintained branch the set is read from.
        let http = http_with_set().with_get(
            "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta",
            &component_meta(
                "SUSE:SLFO:1.2",
                "https://src.opensuse.org/products/SLFO?trackingbranch=slfo-1.2#4681fa1363c6d1a2218eab370c698ad4532efb14",
            ),
        );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert_eq!(set.components[2].branch, "slfo-1.2");
        assert_eq!(set.components[2].packages, 2);
    }

    #[test]
    fn maintained_packages_reads_a_trackingbranch_only_scmsync() {
        let http = http_with_set().with_get(
            "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta",
            &component_meta(
                "SUSE:SLFO:1.2",
                "https://src.opensuse.org/products/SLFO?trackingbranch=slfo-1.2",
            ),
        );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert_eq!(set.components[2].branch, "slfo-1.2");
    }

    #[test]
    fn maintained_packages_refuses_a_commit_pin_without_a_tracking_branch() {
        // Full and abbreviated pins alike: a pin is never sent
        // to the branch read as a branch name.
        for pin in [
            "abc1234",
            "4681fa1363c6d1a2218eab370c698ad4532ef",
            "4681fa1363c6d1a2218eab370c698ad4532efb14",
        ] {
            let http = http_with_set().with_get(
                "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta",
                &component_meta(
                    "SUSE:SLFO:1.2",
                    &format!("https://src.opensuse.org/products/SLFO#{pin}"),
                ),
            );
            let (obs, gitea) = client(&http);
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages("16.0")
                .expect_err("a pin with no tracking branch must fail closed");
            assert!(err.to_string().contains("commit pin"), "{err}");
            assert!(
                !http
                    .get_calls()
                    .iter()
                    .any(|url| url.0.contains(&format!("branches/{pin}"))),
                "the pin reached the branch read: {:?}",
                http.get_calls()
            );
        }
    }

    #[test]
    fn maintained_packages_refuses_a_credentialed_scmsync() {
        let http = http_with_set().with_get(
            "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta",
            &component_meta(
                "SUSE:SLFO:1.2",
                "https://user:secret@src.opensuse.org/products/SLFO#slfo-1.2",
            ),
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a credentialed scmsync must fail closed");
        assert!(err.to_string().contains("credentials"), "{err}");
        assert!(!err.to_string().contains("secret"), "{err}");
    }

    #[test]
    fn maintained_packages_refuses_config_names_as_submodules() {
        // The proven config blobs are exempt as blobs only: as
        // a submodule (or directory) the same name is an
        // unproven shape, never a package row and never
        // silently excluded. A bare `patchinfo` likewise: the
        // meta shape is `patchinfo.*`, so the dotless name is
        // neither meta nor a proven package.
        for name in [
            ".gitattributes",
            ".gitignore",
            ".gitmodules",
            "README.md",
            "failed_package",
            "staging.config",
            "whitelist_maintainership.json",
            "workflow.config",
            "patchinfo",
        ] {
            for kind in ["commit", "tree"] {
                let http = http_with_set().with_get(
                    &format!(
                        "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"
                    ),
                    &tree_json(&[("branding-openSUSE", "commit"), (name, kind)]),
                );
                let (obs, gitea) = client(&http);
                let err = LeapMaintenanceClient::new(&obs, &gitea)
                    .maintained_packages("16.0")
                    .expect_err("a config name outside a blob must fail closed");
                assert!(err.to_string().contains(name), "{kind} {name}: {err}");
            }
        }
        // A bare `patchinfo` blob is not exempt either.
        let http = http_with_set().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
            &tree_json(&[("branding-openSUSE", "commit"), ("patchinfo", "blob")]),
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a bare patchinfo blob must fail closed");
        assert!(err.to_string().contains("patchinfo"), "{err}");
    }

    #[test]
    fn maintained_packages_refuses_separator_shaped_package_names() {
        // A dot is flanked by alphanumerics in the live names
        // (`python3.11`); a trailing `-`/`_` is no live shape.
        // A trailing `+` is live (`gtk+`, `gcc-c++`), so `a+`
        // stays a row beside them.
        for name in ["a.+b", "a-.b", "a-", "a_"] {
            let http = http_with_set().with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json(&[("branding-openSUSE", "commit"), (name, "commit")]),
            );
            let (obs, gitea) = client(&http);
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages("16.0")
                .expect_err("a separator-shaped name must fail closed");
            assert!(err.to_string().contains(name), "{name}: {err}");
        }
        let http = http_with_set().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
            &tree_json(&[
                ("a+", "commit"),
                ("gcc-c++", "commit"),
                ("gtk+", "commit"),
                ("python3.11", "commit"),
            ]),
        );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert_eq!(set.components[0].packages, 4);
    }

    #[test]
    fn maintained_packages_refuses_unpadded_tree_modes() {
        // The exact mode strings are the proven server format:
        // a drift to the unpadded git spelling (`40000`,
        // `644`) is a loud refusal, never a guessed mapping.
        for (path, kind, mode) in [
            ("patchinfo.ga", "tree", "40000"),
            ("_config", "blob", "644"),
            ("branding-openSUSE", "commit", "16000"),
        ] {
            let http = http_with_set().with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
                &tree_json_with_modes(&[
                    ("branding-openSUSE", "commit", "160000"),
                    (path, kind, mode),
                ]),
            );
            let (obs, gitea) = client(&http);
            let err = LeapMaintenanceClient::new(&obs, &gitea)
                .maintained_packages("16.0")
                .expect_err("an unpadded mode must fail closed");
            assert!(err.to_string().contains(path), "{err}");
        }
    }

    #[test]
    fn maintained_packages_refuses_a_component_head_moving_during_the_read() {
        // Components are read one by one; a branch that moves
        // before the set is complete makes the set a mix of
        // two states. The read retries the whole set within
        // its stated bound (three attempts) and refuses when
        // the head moves on every attempt instead of
        // returning a mix as one set.
        let moved = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let moved_json = format!(
            r#"{{"name": "slfo-1.2", "commit": {{"id": "{moved}", "message": "head"}}, "protected": true}}"#
        );
        let head_json = branch_json("slfo-1.2");
        let http = http_with_set().with_get_sequence(
            "https://src.opensuse.org/api/v1/repos/products/SLFO/branches/slfo-1.2",
            &[
                &head_json,
                &moved_json,
                &head_json,
                &moved_json,
                &head_json,
                &moved_json,
            ],
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a head moving on every attempt must fail closed");
        assert!(err.to_string().contains("moved"), "{err}");
        assert!(err.to_string().contains("SUSE:SLFO:1.2"), "{err}");
        assert!(err.to_string().contains("3 attempts"), "{err}");
    }

    #[test]
    fn maintained_packages_retries_a_head_that_moves_then_settles() {
        // One movement inside the bound is not a refusal: the
        // whole set is re-read at the new head and returned
        // once every re-read agrees.
        let moved = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let moved_json = format!(
            r#"{{"name": "slfo-1.2", "commit": {{"id": "{moved}", "message": "head"}}, "protected": true}}"#
        );
        let http = http_with_set()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/products/SLFO/branches/slfo-1.2",
                &[
                    &branch_json("slfo-1.2"),
                    &moved_json,
                    &moved_json,
                    &moved_json,
                ],
            )
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/products/SLFO/git/trees/{moved}"),
                &tree_json(&[("bash", "commit"), ("vim", "commit")]),
            );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        let slfo = set
            .components
            .iter()
            .find(|component| component.project == "SUSE:SLFO:1.2")
            .unwrap();
        assert_eq!(slfo.head, moved);
    }

    #[test]
    fn maintained_packages_refuses_a_composition_moving_during_the_read() {
        // The composition meta is re-read after the trees: a
        // composition that changes under the read (here the
        // component order flips on every attempt) refuses
        // after the stated bound instead of returning a set
        // composed from a meta that no longer stands.
        let flipped = "<project name=\"openSUSE:Leap:16.0\">\
         <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
         <repository name=\"standard\"><arch>x86_64</arch>\
         <path project=\"SUSE:SLFO:1.2\" repository=\"standard\"/>\
         <path project=\"openSUSE:Backports:SLE-16.0\" repository=\"standard\"/>\
         </repository></project>";
        let http = http_with_set().with_get_sequence(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta",
            &[
                leap_meta(),
                flipped,
                leap_meta(),
                flipped,
                leap_meta(),
                flipped,
            ],
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a composition moving on every attempt must fail closed");
        assert!(err.to_string().contains("composition"), "{err}");
        assert!(err.to_string().contains("moved"), "{err}");
        assert!(err.to_string().contains("3 attempts"), "{err}");
        let meta_reads = http
            .get_calls()
            .iter()
            .filter(|(url, _)| url == "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta")
            .count();
        assert_eq!(meta_reads, 6, "base + re-read on each of 3 attempts");
    }

    #[test]
    fn maintained_packages_retries_a_composition_that_moves_then_settles() {
        // The retry re-reads the composition from scratch: a
        // composition that flips once and then stands returns
        // the set in the new composition order.
        let flipped = "<project name=\"openSUSE:Leap:16.0\">\
         <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
         <repository name=\"standard\"><arch>x86_64</arch>\
         <path project=\"SUSE:SLFO:1.2\" repository=\"standard\"/>\
         <path project=\"openSUSE:Backports:SLE-16.0\" repository=\"standard\"/>\
         </repository></project>";
        let http = http_with_set().with_get_sequence(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta",
            &[leap_meta(), flipped, flipped, flipped],
        );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        let projects: Vec<&str> = set
            .components
            .iter()
            .map(|component| component.project.as_str())
            .collect();
        assert_eq!(
            projects,
            vec![
                "openSUSE:Leap:16.0",
                "SUSE:SLFO:1.2",
                "openSUSE:Backports:SLE-16.0"
            ]
        );
    }

    #[test]
    fn maintained_packages_refuses_a_component_meta_moving_during_the_read() {
        // A component meta naming a different maintained
        // branch on the re-read is movement like a moved
        // head: the rows were read from the repo record the
        // meta no longer names, so the set refuses after the
        // stated bound.
        let before = component_meta(
            "SUSE:SLFO:1.2",
            "https://src.opensuse.org/products/SLFO#slfo-1.2",
        );
        let after = component_meta(
            "SUSE:SLFO:1.2",
            "https://src.opensuse.org/products/SLFO#slfo-1.3",
        );
        let http = http_with_set().with_get_sequence(
            "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta",
            &[&before, &after, &before, &after, &before, &after],
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a component meta moving on every attempt must fail closed");
        assert!(err.to_string().contains("SUSE:SLFO:1.2"), "{err}");
        assert!(err.to_string().contains("moved"), "{err}");
        assert!(err.to_string().contains("3 attempts"), "{err}");
    }

    #[test]
    fn maintained_packages_returns_an_auth_error_without_retrying() {
        // Movement is the only retryable outcome: an auth
        // failure is not movement, so it returns at once
        // instead of re-reading against a refused credential
        // within the snapshot bound. The canned success
        // behind each error would answer a retry, so a
        // retried read would return a set, not the error.
        let leap_url = "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta";
        let http = http_with_set()
            .with_get_result_sequence(leap_url, &[Err(ErrorKind::AuthFailed), Ok(leap_meta())]);
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("an auth failure must fail closed");
        assert_eq!(err.kind(), ErrorKind::AuthFailed, "{err}");
        assert_eq!(get_reads(&http, leap_url), 1);
        assert_eq!(
            http.get_calls().len(),
            1,
            "no read follows the auth failure"
        );

        // The same after movement: a composition that moves
        // on the first attempt does not mask an auth failure
        // on the retry, and the auth failure ends the read
        // instead of spending the remaining attempt.
        let flipped = "<project name=\"openSUSE:Leap:16.0\">\
         <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
         <repository name=\"standard\"><arch>x86_64</arch>\
         <path project=\"SUSE:SLFO:1.2\" repository=\"standard\"/>\
         <path project=\"openSUSE:Backports:SLE-16.0\" repository=\"standard\"/>\
         </repository></project>";
        let http = http_with_set().with_get_result_sequence(
            leap_url,
            &[
                Ok(leap_meta()),
                Ok(flipped),
                Err(ErrorKind::AuthFailed),
                Ok(leap_meta()),
            ],
        );
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("an auth failure after movement must fail closed");
        assert_eq!(err.kind(), ErrorKind::AuthFailed, "{err}");
        assert_eq!(get_reads(&http, leap_url), 3);
    }

    #[test]
    fn maintained_packages_retries_a_component_meta_that_moves_then_settles() {
        // One component-meta movement inside the bound is
        // not a refusal: the whole set is re-read from the
        // meta as it now stands and returned once every
        // re-read agrees, naming the new maintained branch.
        let before = component_meta(
            "SUSE:SLFO:1.2",
            "https://src.opensuse.org/products/SLFO#slfo-1.2",
        );
        let after = component_meta(
            "SUSE:SLFO:1.2",
            "https://src.opensuse.org/products/SLFO#slfo-1.3",
        );
        let slfo_url = "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta";
        let http = http_with_set()
            .with_get_sequence(slfo_url, &[&before, &after, &after, &after])
            .with_get(
                "https://src.opensuse.org/api/v1/repos/products/SLFO/branches/slfo-1.3",
                &branch_json("slfo-1.3"),
            );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        let slfo = set
            .components
            .iter()
            .find(|component| component.project == "SUSE:SLFO:1.2")
            .unwrap();
        assert_eq!(slfo.branch, "slfo-1.3");
        assert_eq!(
            get_reads(&http, slfo_url),
            4,
            "base + re-read on 2 attempts"
        );
    }

    #[test]
    fn maintained_packages_retries_a_leap_scmsync_only_movement() {
        // The composition paths stand but the Leap meta's
        // own scmsync names a different maintained branch on
        // the re-read: the Leap rows were read from the
        // record the meta no longer names, so the read
        // retries and returns the set at the new branch.
        let moved = "<project name=\"openSUSE:Leap:16.0\">\
         <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.1</scmsync>\
         <repository name=\"standard\"><arch>x86_64</arch>\
         <path project=\"openSUSE:Backports:SLE-16.0\" repository=\"standard\"/>\
         <path project=\"SUSE:SLFO:1.2\" repository=\"standard\"/>\
         </repository></project>";
        let leap_url = "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta";
        let http = http_with_set()
            .with_get_sequence(leap_url, &[leap_meta(), moved, moved, moved])
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/branches/leap-16.1",
                &branch_json("leap-16.1"),
            );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert_eq!(set.components[0].project, "openSUSE:Leap:16.0");
        assert_eq!(set.components[0].branch, "leap-16.1");
        assert_eq!(
            get_reads(&http, leap_url),
            4,
            "base + re-read on 2 attempts"
        );
    }

    #[test]
    fn maintained_packages_ignores_an_unrelated_meta_edit() {
        // Only the consumed fields are compared on the
        // re-read — the composition paths and each meta's
        // scmsync — so a title or role edit landing during
        // the read is not movement and the set returns on
        // the first attempt.
        let leap_edited = "<project name=\"openSUSE:Leap:16.0\">\
         <title>Edited title</title>\
         <group groupid=\"factory-maintainers\" role=\"maintainer\"/>\
         <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
         <repository name=\"standard\"><arch>x86_64</arch>\
         <path project=\"openSUSE:Backports:SLE-16.0\" repository=\"standard\"/>\
         <path project=\"SUSE:SLFO:1.2\" repository=\"standard\"/>\
         </repository></project>";
        let slfo_before = component_meta(
            "SUSE:SLFO:1.2",
            "https://src.opensuse.org/products/SLFO#slfo-1.2",
        );
        let slfo_edited = "<project name=\"SUSE:SLFO:1.2\">\
         <title>Edited title</title>\
         <group groupid=\"factory-maintainers\" role=\"maintainer\"/>\
         <scmsync>https://src.opensuse.org/products/SLFO#slfo-1.2</scmsync></project>";
        let leap_url = "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta";
        let slfo_url = "https://api.opensuse.org/source/SUSE:SLFO:1.2/_meta";
        let http = http_with_set()
            .with_get_sequence(leap_url, &[leap_meta(), leap_edited])
            .with_get_sequence(slfo_url, &[&slfo_before, slfo_edited]);
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert_eq!(set.packages.len(), 6);
        assert_eq!(get_reads(&http, leap_url), 2, "base + re-read, one attempt");
        assert_eq!(get_reads(&http, slfo_url), 2, "base + re-read, one attempt");
    }

    #[test]
    fn maintained_packages_surfaces_a_standing_unparsable_composition() {
        // A re-read composition that no longer parses is
        // movement, and the retry reads it from scratch:
        // when the broken shape stands, the retry surfaces
        // the shape itself at once instead of reporting
        // movement or spending the remaining attempt. The
        // canned good meta behind it would answer a further
        // retry, so a read that kept retrying would return
        // a set, not the shape error.
        let broken = "<project name=\"openSUSE:Leap:16.0\">\
         <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync></project>";
        let leap_url = "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta";
        let http = http_with_set()
            .with_get_sequence(leap_url, &[leap_meta(), broken, broken, leap_meta()]);
        let (obs, gitea) = client(&http);
        let err = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .expect_err("a standing broken composition must fail closed");
        assert!(
            err.to_string().contains("records no standard repository"),
            "{err}"
        );
        assert!(!err.to_string().contains("attempts"), "{err}");
        assert_eq!(get_reads(&http, leap_url), 3);
    }

    #[test]
    fn maintained_packages_retries_a_first_component_head_that_moves_then_settles() {
        // The first component is read before every later
        // one, so its head moving while the later
        // components are read is the widest mix window: the
        // re-read covers it like the last component, and
        // the retry returns the set at the new head.
        let moved = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let moved_json = format!(
            r#"{{"name": "leap-16.0", "commit": {{"id": "{moved}", "message": "head"}}, "protected": true}}"#
        );
        let http = http_with_set()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/branches/leap-16.0",
                &[
                    &branch_json("leap-16.0"),
                    &moved_json,
                    &moved_json,
                    &moved_json,
                ],
            )
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{moved}"),
                &tree_json(&[("branding-openSUSE", "commit"), ("shared-pkg", "commit")]),
            );
        let (obs, gitea) = client(&http);
        let set = LeapMaintenanceClient::new(&obs, &gitea)
            .maintained_packages("16.0")
            .unwrap();
        assert_eq!(set.components[0].project, "openSUSE:Leap:16.0");
        assert_eq!(set.components[0].head, moved);
    }
}
