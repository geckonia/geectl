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
//!   entries (`patchinfo.*` trees, `000release-packages`,
//!   `0Backports`, config blobs).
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
//! naming another repository, a component without a
//! scmsync branch, a scmsync URL on another Gitea host, an
//! empty component, a tree entry of an unrecognized kind,
//! or a package-shaped tree entry (a package stored as a
//! directory would be silently missed) is likewise an
//! error, never a partial set. The tree read is the strict
//! paged read ([`GiteaClient::repo_tree_complete`]): a
//! truncated or short listing errors instead of returning
//! the entries so far.

use crate::error::{ErrorKind, GeectlError};
use crate::gitea::{GiteaClient, parse_scmsync_url};
use crate::obs::sle::accepted_before_sle_block;
use crate::obs::{ObsClient, ProjectMeta};
use crate::obs_name::valid_obs_name;
use crate::url::{normalize_authority, sanitize_url_for_error};

/// The most component projects one release composition may
/// name, the Leap project itself included. The live shape
/// is three; a composition naming more is a shape this read
/// has not proven and fails closed instead of enumerating
/// an unbounded project list.
const MAX_COMPONENTS: usize = 8;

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
    /// fail closed.
    pub fn maintained_packages(&self, release: &str) -> Result<MaintainedLeapSet, GeectlError> {
        if !valid_leap_release(release) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid Leap release: {release:?} (expected a version like 16.0)"),
            ));
        }
        let leap_project = format!("openSUSE:Leap:{release}");
        let leap_meta = self.obs.project_meta(&leap_project)?;
        let component_projects = composition(&leap_project, &leap_meta)?;
        let mut components = Vec::with_capacity(component_projects.len());
        let mut packages = Vec::new();
        for project in &component_projects {
            let meta = if *project == leap_project {
                leap_meta.clone()
            } else {
                self.obs.project_meta(project)?
            };
            let (component, rows) = self.component_packages(project, &meta)?;
            components.push(component);
            packages.extend(rows);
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
        let Some(branch) = parsed.branch.filter(|branch| !branch.is_empty()) else {
            return Err(malformed(format!(
                "{project} records a scmsync repo with no maintained branch: {}",
                sanitize_url_for_error(scmsync)
            )));
        };
        if crate::gitea::looks_like_full_commit_sha(&branch) {
            return Err(malformed(format!(
                "{project} records a scmsync commit, not a maintained branch: {}",
                sanitize_url_for_error(scmsync)
            )));
        }
        let head = self
            .gitea
            .branch_head(&parsed.owner, &parsed.repo, &branch)?;
        let tree = self
            .gitea
            .repo_tree_complete(&parsed.owner, &parsed.repo, &head, false)?;
        let mut rows = Vec::new();
        for entry in &tree.entries {
            match entry.entry_type.as_str() {
                "commit" => {
                    // Meta packages are never maintained packages to
                    // sweep: the one shape `sle_membership`
                    // accepts before the SLE block.
                    if accepted_before_sle_block(&entry.path) {
                        continue;
                    }
                    if !valid_obs_name(&entry.path) {
                        return Err(malformed(format!(
                            "unexpected package entry {:?} in the {} tree of {project}: not a package name",
                            entry.path,
                            format_args!("{}/{}", parsed.owner, parsed.repo)
                        )));
                    }
                    rows.push(MaintainedLeapPackage {
                        project: project.to_string(),
                        package: entry.path.clone(),
                    });
                }
                // Meta directories ride in the project repo
                // beside the package submodules: patchinfo
                // packages, the `.gitea` config, and the
                // `0*`/`_*` meta packages. Any other tree
                // entry is package-shaped — a package stored
                // as a directory instead of a submodule —
                // and reading past it would silently drop
                // that package from the set.
                "tree" if is_meta_tree(&entry.path) => {}
                "blob" => {}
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

/// A Leap release version (`16.0`): digits, one dot, digits.
fn valid_leap_release(release: &str) -> bool {
    let Some((major, minor)) = release.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.len() <= 3
        && minor.len() <= 3
        && major.bytes().all(|byte| byte.is_ascii_digit())
        && minor.bytes().all(|byte| byte.is_ascii_digit())
}

/// A meta directory in a component project repo: the
/// patchinfo packages, the `.gitea` config, and the
/// `0*`/`_*` meta packages (`000release-packages`,
/// `0Backports`).
fn is_meta_tree(path: &str) -> bool {
    path.starts_with("patchinfo.")
        || path.starts_with('.')
        || path.starts_with('0')
        || path.starts_with('_')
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
        let entries: Vec<String> = entries
            .iter()
            .map(|(path, kind)| {
                format!(
                    r#"{{"path": "{path}", "mode": "040000", "type": "{kind}", "size": 0, "sha": "{TREE_SHA}"}}"#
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
        for release in ["", "16", "leap-16.0", "16.0.1", "16.x", "../16.0"] {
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
}
