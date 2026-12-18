//! `meta` — the unified meta write: one operation for both backends.
//!
//! Unified for the end user, separate backend logic underneath:
//! the caller names a target — an OBS project, an OBS package, or
//! a Gitea repository — and the same `set_meta` call writes it.
//! The OBS arm is the `set-project-meta` / `set-package-meta`
//! leaves' write (read the meta, edit the fields in place, PUT
//! only when something changed); the Gitea arm is the
//! repo-settings write (`GiteaClient::repo_edit`: PATCH only the
//! fields that are set).
//!
//! The fields that converge are the description and the URL (the
//! Gitea `website`): those are the fields this operation sets, on
//! either backend. What does not converge stays on its own leaf:
//! the OBS title, scmsync, devel project, and persons live on
//! `remote set-project-meta` / `remote set-package-meta`, and a
//! Gitea rename, privacy change, or default-branch change is not
//! a meta field at all: they stay out of this operation by scope —
//! the convergent field set is description + URL. A field this
//! operation does not set is never touched on either backend.
//! `--clear` clears a field instead of setting it: on OBS the
//! merged meta drops the value, on Gitea the edit sends an empty
//! string, which the server clears.
//!
//! The client holds the two backends side by side, like
//! `PullRequestClient`: each arm is present only when its client
//! was built, and an arm without its client fails closed naming
//! the credentials it needs. The client itself resolves no
//! credentials — the caller builds the arm clients, so the
//! unified surface works with whatever credential resolution the
//! caller has; it assumes no login scheme beyond the clients it
//! is given.

use crate::error::{ErrorKind, GeectlError};
use crate::gitea::{GiteaClient, RepoEditOptions};
use crate::obs::{
    DevelGuardBypass, DryRun, ObsClient, PackageMeta, ProjectMeta, validate_meta_url,
};

/// The backend a meta write targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaBackend {
    /// An OBS project or package.
    Obs,
    /// A Gitea repository.
    Gitea,
}

impl MetaBackend {
    /// The backend name as it appears in the result payload.
    pub fn as_str(&self) -> &'static str {
        match self {
            MetaBackend::Obs => "obs",
            MetaBackend::Gitea => "gitea",
        }
    }
}

/// The target of a meta write: an OBS project, an OBS package, or
/// a Gitea repository. The target selects the backend — no flag
/// does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaTarget {
    /// An OBS project's meta.
    ObsProject {
        /// The OBS project.
        project: String,
    },
    /// An OBS package's meta.
    ObsPackage {
        /// The OBS project the package lives in.
        project: String,
        /// The OBS package.
        package: String,
    },
    /// A Gitea repository's settings.
    GiteaRepo {
        /// The repository owner.
        owner: String,
        /// The repository name.
        repo: String,
    },
}

impl MetaTarget {
    /// The backend this target writes on.
    pub fn backend(&self) -> MetaBackend {
        match self {
            MetaTarget::ObsProject { .. } | MetaTarget::ObsPackage { .. } => MetaBackend::Obs,
            MetaTarget::GiteaRepo { .. } => MetaBackend::Gitea,
        }
    }

    /// The target as the result line names it: `project P`,
    /// `package P/K`, `repo O/R`.
    pub fn describe(&self) -> String {
        match self {
            MetaTarget::ObsProject { project } => format!("project {project}"),
            MetaTarget::ObsPackage { project, package } => {
                format!("package {project}/{package}")
            }
            MetaTarget::GiteaRepo { owner, repo } => format!("repo {owner}/{repo}"),
        }
    }
}

/// The fields a meta write sets: the description and the URL. An
/// absent field keeps the current value on either backend; on
/// Gitea an absent field is not sent at all. A field can be cleared
/// instead of set: on OBS the merged meta drops the value, on
/// Gitea the edit sends an empty string, which the server clears.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetaFields {
    /// A short description; omitted when unset.
    pub description: Option<String>,
    /// A URL with more information about the target; the Gitea
    /// `website` on the Gitea arm.
    pub url: Option<String>,
    /// Clear the description; refused together with `--description`.
    pub clear_description: bool,
    /// Clear the URL; refused together with `--url`.
    pub clear_url: bool,
}

impl MetaFields {
    /// True when at least one field is set or cleared: a write
    /// with nothing to write is a no-op, refused before any call.
    pub fn has_fields(&self) -> bool {
        self.description.is_some() || self.url.is_some() || self.clear_description || self.clear_url
    }

    /// Validate the fields: at least one set or cleared, no field
    /// empty, and no field both set and cleared — an empty value is
    /// an input error, not a clear; `--clear` is the clear.
    pub fn validate(&self) -> Result<(), GeectlError> {
        if !self.has_fields() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "meta set needs at least one of --description, --url, --clear",
            ));
        }
        if self.description.is_some() && self.clear_description {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--description and --clear description conflict: pass one, not both",
            ));
        }
        if self.url.is_some() && self.clear_url {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--url and --clear url conflict: pass one, not both",
            ));
        }
        if self.description.as_deref() == Some("") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--description must not be empty: use --clear description to clear it",
            ));
        }
        if self.url.as_deref() == Some("") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--url must not be empty: use --clear url to clear it",
            ));
        }
        Ok(())
    }

    /// The fields a `meta set` call sets, as `name: value` entries
    /// for the result line — the same shape as the `remote`
    /// set-meta leaves' field list.
    pub fn field_list(&self) -> Vec<String> {
        let mut fields = Vec::new();
        if let Some(description) = &self.description {
            fields.push(format!("description: {description}"));
        }
        if self.clear_description {
            fields.push("clear description".to_string());
        }
        if let Some(url) = &self.url {
            // The list renders into the result line and the payload:
            // a re-asserted stored credentialed URL is allowed —
            // unchanged values are never re-validated — so the list
            // redacts it instead of echoing the stored credential.
            fields.push(format!("url: {}", crate::url::sanitize_url_for_error(url)));
        }
        if self.clear_url {
            fields.push("clear url".to_string());
        }
        fields
    }
}

/// A whole meta document for a `set_whole_meta` call: the typed
/// meta of one OBS project or package, as `remote project-meta` /
/// `remote package-meta` emits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WholeMeta {
    /// A whole project meta.
    Project(ProjectMeta),
    /// A whole package meta.
    Package(PackageMeta),
}

/// The meta a `set_meta` call wrote: the backend, the target, and
/// the resulting description and URL — the merged values on the
/// OBS arm, the edited repo's values on the Gitea arm, the flag
/// values in dry-run (where the current values are unread).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetMeta {
    /// The backend the write ran on.
    pub backend: MetaBackend,
    /// The target the write ran on.
    pub target: MetaTarget,
    /// The resulting description, when the meta carries one.
    pub description: Option<String>,
    /// The resulting URL, when the meta carries one.
    pub url: Option<String>,
}

/// The unified meta-write client: the OBS client and the Gitea
/// client side by side, each optional. A target's arm runs only
/// when its client is present; an arm without its client fails
/// closed naming the credentials it needs, like the
/// pull-request client's arms.
pub struct MetaClient<'a> {
    obs: Option<&'a ObsClient<'a>>,
    gitea: Option<&'a GiteaClient<'a>>,
}

impl<'a> MetaClient<'a> {
    /// Build the client from the arm clients: either may be
    /// absent, and the arms that are absent fail closed when
    /// their target is written.
    pub fn new(obs: Option<&'a ObsClient<'a>>, gitea: Option<&'a GiteaClient<'a>>) -> Self {
        Self { obs, gitea }
    }

    /// The OBS arm client, when one was built.
    pub fn obs(&self) -> Option<&ObsClient<'a>> {
        self.obs
    }

    /// The Gitea arm client, when one was built.
    pub fn gitea(&self) -> Option<&GiteaClient<'a>> {
        self.gitea
    }

    /// Write the meta of `target`: the description and/or URL in
    /// `fields`. On the OBS arm the meta is read, the fields are
    /// merged onto it, and the merged meta is written — the same
    /// in-place terms as `set-project-meta` / `set-package-meta`,
    /// so settings outside the typed meta survive untouched and
    /// nothing is PUT when nothing changed. The read is the
    /// authenticated read: the public endpoint 404s on a hidden
    /// target and answers a reduced view where it answers at all,
    /// so a merge base from the public read would refuse the write
    /// or wipe the fields the public view omits. A live read without
    /// OBS credentials fails closed with MissingCredentials
    /// (exit 51) before any request, like `set-project-meta` /
    /// `set-package-meta`.
    /// In dry-run the merge
    /// starts from the current meta, like the `remote` leaves, and
    /// the write is recorded in the plan. On the Gitea arm the
    /// fields go through the repo edit, which sends only the
    /// fields that are set. The fields are validated before any
    /// arm runs, so an empty write fails as InvalidInput once the
    /// arm's client resolves; without credentials the call fails
    /// closed with MissingCredentials before the write runs.
    /// A credentialed --url refuses on the Gitea arm, and on the
    /// OBS arms when it would change the stored URL — re-asserting
    /// the stored URL is a no-op success, like the `remote` leaves.
    ///
    /// `bypass` bypasses the opt-in devel-project write guard on
    /// the OBS package arm (`GEECTL_GUARD_DEVEL_WRITES=1`): the
    /// OBS project and Gitea arms carry no devel mapping, so they
    /// ignore it.
    pub fn set_meta(
        &self,
        target: &MetaTarget,
        fields: &MetaFields,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<SetMeta, GeectlError> {
        fields.validate()?;
        match target {
            MetaTarget::ObsProject { project } => {
                let obs = self.obs.ok_or_else(|| missing_obs_arm(target))?;
                // The merge starts from the current meta, in dry-run
                // too: a dry run that merges from an empty meta
                // plans the wrong write. The read needs credentials,
                // like the live path's read — without them the plan
                // fails closed with MissingCredentials (exit 51),
                // like the live path.
                if !obs.has_auth() {
                    return Err(missing_obs_arm(target));
                }
                // One shared snapshot for the merge and the write:
                // the leaf re-reading would merge the first
                // snapshot's meta onto a second snapshot's body and
                // revert a change landing between the reads.
                let (snapshot, current) = obs.read_project_meta(project)?;
                // The URL is validated only when it would change the
                // stored value, like the `remote` leaves.
                if let Some(url) = &fields.url {
                    if current.url.as_deref() != Some(url.as_str()) {
                        validate_meta_url(url)?;
                    }
                }
                let merged = merge_project_meta(&current, fields);
                obs.set_project_meta_from_snapshot(project, &merged, dry_run, &snapshot)?;
                Ok(SetMeta {
                    backend: MetaBackend::Obs,
                    target: target.clone(),
                    description: merged.description,
                    url: merged.url,
                })
            }
            MetaTarget::ObsPackage { project, package } => {
                let obs = self.obs.ok_or_else(|| missing_obs_arm(target))?;
                // The merge starts from the current meta, in dry-run
                // too: a dry run that merges from an empty meta
                // plans the wrong write. The read needs credentials,
                // like the live path's read — without them the plan
                // fails closed with MissingCredentials (exit 51),
                // like the live path.
                if !obs.has_auth() {
                    return Err(missing_obs_arm(target));
                }
                // One shared snapshot for the merge and the write:
                // the leaf re-reading would merge the first
                // snapshot's meta onto a second snapshot's body and
                // revert a change landing between the reads.
                let (snapshot, current) = obs.read_package_meta(project, package)?;
                // The URL is validated only when it would change the
                // stored value, like the `remote` leaves.
                if let Some(url) = &fields.url {
                    if current.url.as_deref() != Some(url.as_str()) {
                        validate_meta_url(url)?;
                    }
                }
                let merged = merge_package_meta(&current, fields);
                obs.set_package_meta_from_snapshot(
                    project, package, &merged, dry_run, bypass, &snapshot,
                )?;
                Ok(SetMeta {
                    backend: MetaBackend::Obs,
                    target: target.clone(),
                    description: merged.description,
                    url: merged.url,
                })
            }
            MetaTarget::GiteaRepo { owner, repo } => {
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                // The Gitea arm reads no stored value — repo_edit
                // sends only the set fields — so any credentialed
                // --url refuses here.
                if let Some(url) = &fields.url {
                    validate_meta_url(url)?;
                }
                let options = RepoEditOptions {
                    description: fields.description.clone(),
                    website: fields.url.clone(),
                    clear_description: fields.clear_description,
                    clear_website: fields.clear_url,
                };
                let edited = gitea.repo_edit(owner, repo, &options, dry_run)?;
                // The result carries the cleared value as absent, so
                // both arms report a clear the same way (null, not
                // an empty string).
                let (description, url) = match edited {
                    Some(repository) => (
                        repository.description.filter(|d| !d.is_empty()),
                        repository.website.filter(|w| !w.is_empty()),
                    ),
                    None => (fields.description.clone(), fields.url.clone()),
                };
                Ok(SetMeta {
                    backend: MetaBackend::Gitea,
                    target: target.clone(),
                    description,
                    url,
                })
            }
        }
    }

    /// Write the whole meta of `target` from a typed document: the
    /// OBS arm of `set_project_meta` / `set_package_meta`, fed the
    /// file's meta instead of field merges. Fields the document
    /// omits are cleared, like the `remote` leaves' `--from-file`;
    /// settings outside the typed meta survive untouched. The
    /// Gitea arm has no whole-file meta concept and fails closed
    /// naming it. The document must name its target: a project
    /// meta for a different project, or a package meta for a
    /// different project/package, fails as InvalidInput before any
    /// write (the OBS leaf's own name check).
    ///
    /// `bypass` bypasses the opt-in devel-project write guard on
    /// the OBS package arm, like `set_meta`: the OBS project arm
    /// carries no devel mapping, so it ignores it.
    pub fn set_whole_meta(
        &self,
        target: &MetaTarget,
        whole: WholeMeta,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<SetMeta, GeectlError> {
        match (target, whole) {
            (MetaTarget::ObsProject { project }, WholeMeta::Project(meta)) => {
                let obs = self.obs.ok_or_else(|| missing_obs_arm(target))?;
                obs.set_project_meta(project, &meta, dry_run)?;
                Ok(SetMeta {
                    backend: MetaBackend::Obs,
                    target: target.clone(),
                    description: meta.description,
                    url: meta.url,
                })
            }
            (MetaTarget::ObsPackage { project, package }, WholeMeta::Package(meta)) => {
                let obs = self.obs.ok_or_else(|| missing_obs_arm(target))?;
                obs.set_package_meta(project, package, &meta, dry_run, bypass)?;
                Ok(SetMeta {
                    backend: MetaBackend::Obs,
                    target: target.clone(),
                    description: meta.description,
                    url: meta.url,
                })
            }
            (MetaTarget::GiteaRepo { .. }, _) => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "meta set --from-file has no Gitea arm: Gitea has no whole-file meta concept — repo settings are field-wise only, use --description/--url",
            )),
            _ => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "meta set --from-file: the file's meta does not match its target (a project file for a package target, or the reverse)",
            )),
        }
    }
}

/// The missing-OBS-arm error for `target`: the write needs OBS
/// credentials, named for the target it ran on — a package write
/// without them reports "OBS package", not "OBS project".
fn missing_obs_arm(target: &MetaTarget) -> GeectlError {
    // Only the OBS arms call this; a Gitea target never reaches
    // it, so it names the project wording as a defensive default.
    let what = match target {
        MetaTarget::ObsProject { .. } => "project",
        MetaTarget::ObsPackage { .. } => "package",
        MetaTarget::GiteaRepo { .. } => "project",
    };
    GeectlError::new(
        ErrorKind::MissingCredentials,
        format!(
            "cannot set meta on an OBS {what} without OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])"
        ),
    )
}

/// The missing-Gitea-arm error: the write needs a Gitea token.
fn missing_gitea_arm() -> GeectlError {
    GeectlError::new(
        ErrorKind::MissingCredentials,
        "cannot set meta on a Gitea repository without a Gitea token (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
    )
}

/// Merge the fields onto the current project meta: a field
/// replaces its value, an absent field keeps the current value.
fn merge_project_meta(current: &ProjectMeta, fields: &MetaFields) -> ProjectMeta {
    let mut merged = current.clone();
    if let Some(description) = &fields.description {
        merged.description = Some(description.clone());
    }
    if fields.clear_description {
        merged.description = None;
    }
    if let Some(url) = &fields.url {
        merged.url = Some(url.clone());
    }
    if fields.clear_url {
        merged.url = None;
    }
    merged
}

/// Merge the fields onto the current package meta: a field
/// replaces its value, an absent field keeps the current value.
fn merge_package_meta(current: &PackageMeta, fields: &MetaFields) -> PackageMeta {
    let mut merged = current.clone();
    if let Some(description) = &fields.description {
        merged.description = Some(description.clone());
    }
    if fields.clear_description {
        merged.description = None;
    }
    if let Some(url) = &fields.url {
        merged.url = Some(url.clone());
    }
    if fields.clear_url {
        merged.url = None;
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::gitea::GiteaClient;
    use crate::obs::test_support::{FakeHttp, basic_credentials, run_test_in_subprocess};

    const PROJECT_META: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><description>Old description</description><lock><enable/></lock><person userid=\"alice\" role=\"maintainer\"/><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><build><disable/></build></project>";

    const PACKAGE_META: &str = "<package name=\"foo\" project=\"home:scarabeus_iv\"><title>Old title</title><description>Old description</description><url>https://example.com/old</url><scmsync>https://github.com/openSUSE/foo.git</scmsync><releasename>foo</releasename><devel project=\"devel:languages:python\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>";

    const PROJECT_META_CREDENTIALED_URL: &str = "<project name=\"home:scarabeus_iv\"><title>Old title</title><description>Old description</description><url>https://user:MARKER@example.com/old</url><lock><enable/></lock><person userid=\"alice\" role=\"maintainer\"/><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><build><disable/></build></project>";

    const GITEA_BASE: &str = "https://src.opensuse.org";

    fn bearer() -> Credentials {
        Credentials::Bearer {
            token: ["test", "token"].join("-"),
        }
    }

    fn obs_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    fn gitea_client(http: &FakeHttp) -> GiteaClient<'_> {
        GiteaClient::with_base(http, GITEA_BASE, bearer()).unwrap()
    }

    /// A repo JSON body, shaped like Gitea 1.24.7 answers, with
    /// the given description and website: the edited repo the
    /// PATCH response carries.
    fn repo_json(description: &str, website: &str) -> String {
        format!(
            r#"{{"id": 7, "owner": {{"login": "pool"}}, "name": "systemd", "full_name": "pool/systemd", "description": "{description}", "website": "{website}", "empty": false, "private": false, "fork": false, "parent": null, "html_url": "{GITEA_BASE}/pool/systemd", "ssh_url": "gitea@src.opensuse.org:pool/systemd.git", "clone_url": "{GITEA_BASE}/pool/systemd.git", "default_branch": "factory"}}"#
        )
    }

    fn fields(description: Option<&str>, url: Option<&str>) -> MetaFields {
        MetaFields {
            description: description.map(str::to_string),
            url: url.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn validate_accepts_a_clear_only() {
        let fields = MetaFields {
            clear_description: true,
            ..Default::default()
        };
        assert!(fields.validate().is_ok());
        assert!(fields.has_fields());
        assert_eq!(fields.field_list(), vec!["clear description".to_string()]);
    }

    #[test]
    fn validate_refuses_set_and_clear_of_the_same_field() {
        let fields = MetaFields {
            description: Some("x".to_string()),
            clear_description: true,
            ..Default::default()
        };
        let err = fields.validate().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("--description and --clear description conflict")
        );
        let fields = MetaFields {
            url: Some("https://example.com".to_string()),
            clear_url: true,
            ..Default::default()
        };
        let err = fields.validate().unwrap_err();
        assert!(err.to_string().contains("--url and --clear url conflict"));
    }

    #[test]
    fn validate_refuses_an_empty_value_with_the_clear_pointer() {
        let fields = MetaFields {
            description: Some(String::new()),
            ..Default::default()
        };
        let err = fields.validate().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--clear description"));
    }

    #[test]
    fn validate_no_longer_refuses_a_credentialed_url_itself() {
        // The URL check moved to the arms: the OBS arms refuse only
        // a changed credentialed value, so the fields accept one
        // here and the arms decide.
        let fields = MetaFields {
            url: Some("https://user:MARKER@example.com/foo".to_string()),
            ..Default::default()
        };
        assert!(fields.validate().is_ok());
    }

    #[test]
    fn obs_project_arm_allows_reasserting_the_stored_credentialed_url() {
        // The remote leaves treat a flag naming the held value as a
        // no-op: the OBS arm of `meta set` does the same, so a URL
        // the server stored before credentialed URLs were refused
        // can still be re-asserted.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META_CREDENTIALED_URL,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let set = client
            .set_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                &fields(None, Some("https://user:MARKER@example.com/old")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(
            set.url.as_deref(),
            Some("https://user:MARKER@example.com/old")
        );
        // Nothing changed, so nothing is PUT.
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn obs_project_arm_refuses_a_changed_credentialed_url() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META_CREDENTIALED_URL,
        );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let err = client
            .set_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                &fields(None, Some("https://user:MARKER@example.com/new")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(!err.to_string().contains("MARKER"), "{err}");
        // The read precedes the refusal, and no write is attempted.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn gitea_arm_refuses_a_credentialed_url() {
        // The Gitea arm reads no stored value — repo_edit sends
        // only the set fields — so any credentialed --url refuses.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let client = MetaClient::new(None, Some(&gitea));
        let err = client
            .set_meta(
                &MetaTarget::GiteaRepo {
                    owner: "pool".to_string(),
                    repo: "systemd".to_string(),
                },
                &fields(None, Some("https://user:MARKER@example.com/foo")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(!err.to_string().contains("MARKER"), "{err}");
    }

    #[test]
    fn field_list_sanitizes_a_reasserted_credentialed_url() {
        // The list renders into the result line and the payload: a
        // re-asserted stored credentialed URL is allowed on the OBS
        // arms, so the list redacts it.
        let fields = MetaFields {
            url: Some("https://user:MARKER@example.com/foo".to_string()),
            ..Default::default()
        };
        assert_eq!(
            fields.field_list(),
            vec!["url: https://example.com/foo".to_string()]
        );
    }

    #[test]
    fn obs_project_arm_sets_description_and_keeps_the_rest() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let target = MetaTarget::ObsProject {
            project: "home:scarabeus_iv".to_string(),
        };
        let set = client
            .set_meta(
                &target,
                &fields(Some("New description"), None),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.backend, MetaBackend::Obs);
        assert_eq!(set.target, target);
        assert_eq!(set.description.as_deref(), Some("New description"));
        assert_eq!(set.url, None);
        // One read, on the authenticated endpoint: the read and the
        // write share the snapshot, and the public endpoint is never
        // read on a write path.
        assert_eq!(http.get_calls().len(), 1);
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<description>New description</description>"));
        assert!(rendered.contains("<title>Old title</title>"));
        assert!(rendered.contains("<lock><enable/></lock>"));
        assert!(rendered.contains("<person userid=\"alice\" role=\"maintainer\"/>"));
        assert!(rendered.contains("<repository name=\"openSUSE_Tumbleweed\">"));
    }

    #[test]
    fn obs_project_arm_clears_description_and_keeps_the_rest() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let target = MetaTarget::ObsProject {
            project: "home:scarabeus_iv".to_string(),
        };
        let set = client
            .set_meta(
                &target,
                &MetaFields {
                    clear_description: true,
                    ..Default::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.description, None);
        assert_eq!(set.url, None);
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(!rendered.contains("<description>"));
        assert!(rendered.contains("<title>Old title</title>"));
        assert!(rendered.contains("<lock><enable/></lock>"));
        assert!(rendered.contains("<person userid=\"alice\" role=\"maintainer\"/>"));
    }

    #[test]
    fn obs_project_arm_merges_onto_the_authenticated_meta() {
        // The OBS arm reads its merge base on the authenticated
        // route, so the write goes through and nothing beyond
        // the given field changes.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                PROJECT_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let set = client
            .set_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                &fields(Some("New description"), None),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.description.as_deref(), Some("New description"));
        assert_eq!(set.url, None);
        assert!(
            http.get_calls().iter().all(|(url, authed)| {
                url == "https://api.opensuse.org/source/home:scarabeus_iv/_meta" && *authed
            }),
            "no read may touch the public endpoint: {:?}",
            http.get_calls()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<description>New description</description>"));
        assert!(rendered.contains("<title>Old title</title>"));
        assert!(rendered.contains("<lock><enable/></lock>"));
        assert!(rendered.contains("<person userid=\"alice\" role=\"maintainer\"/>"));
        assert!(rendered.contains("<repository name=\"openSUSE_Tumbleweed\">"));
    }

    #[test]
    fn obs_package_arm_sets_url_and_keeps_the_rest() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let target = MetaTarget::ObsPackage {
            project: "home:scarabeus_iv".to_string(),
            package: "foo".to_string(),
        };
        let set = client
            .set_meta(
                &target,
                &fields(None, Some("https://example.com/new")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.description.as_deref(), Some("Old description"));
        assert_eq!(set.url.as_deref(), Some("https://example.com/new"));
        // One read, on the authenticated endpoint: the read and the
        // write share the snapshot, and the public endpoint is never
        // read on a write path.
        assert_eq!(http.get_calls().len(), 1);
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<url>https://example.com/new</url>"));
        assert!(rendered.contains("<description>Old description</description>"));
        assert!(rendered.contains("<title>Old title</title>"));
    }

    #[test]
    fn obs_package_arm_merges_onto_the_authenticated_meta() {
        // The OBS arm reads its merge base on the authenticated
        // route, so the write goes through and nothing beyond
        // the given field changes.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                PACKAGE_META,
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let set = client
            .set_meta(
                &MetaTarget::ObsPackage {
                    project: "home:scarabeus_iv".to_string(),
                    package: "foo".to_string(),
                },
                &fields(None, Some("https://example.com/new")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.description.as_deref(), Some("Old description"));
        assert_eq!(set.url.as_deref(), Some("https://example.com/new"));
        assert!(
            http.get_calls().iter().all(|(url, authed)| {
                url == "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta" && *authed
            }),
            "no read may touch the public endpoint: {:?}",
            http.get_calls()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        let rendered = &puts[0].1;
        assert!(rendered.contains("<url>https://example.com/new</url>"));
        assert!(rendered.contains("<description>Old description</description>"));
        assert!(rendered.contains("<title>Old title</title>"));
        assert!(rendered.contains("devel:languages:python"));
        assert!(rendered.contains("<person userid=\"alice\" role=\"maintainer\"/>"));
    }

    /// Helper run only as a subprocess by `obs_package_arm_refuses_a_devel_project_target_when_the_guard_is_on`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn obs_package_arm_refuses_a_devel_project_target_when_the_guard_is_on_subprocess_helper() {
        if std::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo/_meta",
                "<package name=\"foo\" project=\"devel:tools\"><title>Old title</title><description>Old description</description><url>https://example.com/old</url><devel project=\"devel:languages:python\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"foo\"/></package>",
            );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let err = client
            .set_meta(
                &MetaTarget::ObsPackage {
                    project: "devel:tools".to_string(),
                    package: "foo".to_string(),
                },
                &fields(Some("New description"), None),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        // The merge-base read goes out before the guard, like the
        // `remote` leaf's own read; the guard's Factory lookup
        // follows it, and nothing is PUT past the refusal.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/devel:tools/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
            ]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn obs_package_arm_refuses_a_devel_project_target_when_the_guard_is_on() {
        run_test_in_subprocess(
            "meta::tests::obs_package_arm_refuses_a_devel_project_target_when_the_guard_is_on_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `obs_package_arm_force_bypasses_the_devel_project_guard`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn obs_package_arm_force_bypasses_the_devel_project_guard_subprocess_helper() {
        if std::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo/_meta",
                "<package name=\"foo\" project=\"devel:tools\"><title>Old title</title><description>Old description</description><url>https://example.com/old</url><devel project=\"devel:languages:python\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"foo\"/></package>",
            )
            .with_put(
                "https://api.opensuse.org/source/devel:tools/foo/_meta",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let set = client
            .set_meta(
                &MetaTarget::ObsPackage {
                    project: "devel:tools".to_string(),
                    package: "foo".to_string(),
                },
                &fields(Some("New description"), None),
                &DryRun::new(false),
                DevelGuardBypass::Bypass,
            )
            .unwrap();
        assert_eq!(set.description.as_deref(), Some("New description"));
        assert_eq!(http.put_calls().len(), 1);
    }
    #[test]
    fn obs_package_arm_force_bypasses_the_devel_project_guard() {
        run_test_in_subprocess(
            "meta::tests::obs_package_arm_force_bypasses_the_devel_project_guard_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `set_whole_meta_package_arm_refuses_a_devel_project_target_when_the_guard_is_on`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn set_whole_meta_package_arm_refuses_a_devel_project_target_when_the_guard_is_on_subprocess_helper()
     {
        if std::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"foo\"/></package>",
        );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let mut meta = empty_package_meta("devel:tools", "foo");
        meta.description = Some("Whole description".to_string());
        let err = client
            .set_whole_meta(
                &MetaTarget::ObsPackage {
                    project: "devel:tools".to_string(),
                    package: "foo".to_string(),
                },
                WholeMeta::Package(meta),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn set_whole_meta_package_arm_refuses_a_devel_project_target_when_the_guard_is_on() {
        run_test_in_subprocess(
            "meta::tests::set_whole_meta_package_arm_refuses_a_devel_project_target_when_the_guard_is_on_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn obs_client_construction_fails_closed_without_credentials() {
        // A live write without OBS credentials fails closed with
        // MissingCredentials (exit 51) before any request: the
        // merge-base
        // read must not go out unauthenticated, where a hidden
        // target would answer 404 and the write would report
        // NotFound instead of the missing credentials. No
        // unauthenticated client exists at all, so the
        // construction itself is the refusal.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn obs_arm_dry_run_plans_and_writes_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let dry_run = DryRun::new(true);
        let set = client
            .set_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                &fields(Some("New description"), None),
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.description.as_deref(), Some("New description"));
        assert_eq!(set.url, None);
        // The merge and the detection share one snapshot, so the
        // meta is read once.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set project meta of home:scarabeus_iv".to_string()]
        );
    }

    fn empty_project_meta(project: &str) -> ProjectMeta {
        ProjectMeta {
            name: project.to_string(),
            kind: None,
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel: None,
            persons: Vec::new(),
            groups: Vec::new(),
            repositories: Vec::new(),
            maintenance: Vec::new(),
        }
    }

    fn empty_package_meta(project: &str, package: &str) -> PackageMeta {
        PackageMeta {
            name: package.to_string(),
            project: project.to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: Vec::new(),
            groups: Vec::new(),
            build: Vec::new(),
        }
    }

    fn whole_project_meta() -> WholeMeta {
        let mut meta = empty_project_meta("home:scarabeus_iv");
        meta.description = Some("Whole description".to_string());
        meta.url = Some("https://example.com/whole".to_string());
        WholeMeta::Project(meta)
    }

    fn whole_package_meta() -> WholeMeta {
        let mut meta = empty_package_meta("home:scarabeus_iv", "foo");
        meta.description = Some("Whole description".to_string());
        meta.url = Some("https://example.com/whole".to_string());
        WholeMeta::Package(meta)
    }

    #[test]
    fn set_whole_meta_project_dry_run_plans_and_writes_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let dry_run = DryRun::new(true);
        let set = client
            .set_whole_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                whole_project_meta(),
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.backend, MetaBackend::Obs);
        assert_eq!(set.description.as_deref(), Some("Whole description"));
        assert_eq!(set.url.as_deref(), Some("https://example.com/whole"));
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set project meta of home:scarabeus_iv".to_string()]
        );
    }

    #[test]
    fn set_whole_meta_package_dry_run_plans_and_writes_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let dry_run = DryRun::new(true);
        let set = client
            .set_whole_meta(
                &MetaTarget::ObsPackage {
                    project: "home:scarabeus_iv".to_string(),
                    package: "foo".to_string(),
                },
                whole_package_meta(),
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.backend, MetaBackend::Obs);
        assert_eq!(set.description.as_deref(), Some("Whole description"));
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set package meta of home:scarabeus_iv/foo".to_string()]
        );
    }

    #[test]
    fn set_whole_meta_gitea_arm_fails_closed() {
        // Gitea has no whole-file meta concept: the arm refuses
        // naming it, before any client is needed.
        let client = MetaClient::new(None, None);
        let err = client
            .set_whole_meta(
                &MetaTarget::GiteaRepo {
                    owner: "pool".to_string(),
                    repo: "systemd".to_string(),
                },
                whole_project_meta(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("no whole-file meta concept"),
            "message: {}",
            err
        );
    }

    #[test]
    fn set_whole_meta_mismatched_document_fails() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let err = client
            .set_whole_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                whole_package_meta(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn obs_project_arm_unchanged_writes_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            PROJECT_META,
        );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let set = client
            .set_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                &fields(Some("Old description"), None),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.description.as_deref(), Some("Old description"));
        assert_eq!(set.url, None);
        // One authenticated read and no PUT: the requested
        // description is already the current one, so the merged meta
        // equals the fetched meta.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn obs_package_arm_unchanged_writes_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let set = client
            .set_meta(
                &MetaTarget::ObsPackage {
                    project: "home:scarabeus_iv".to_string(),
                    package: "foo".to_string(),
                },
                &fields(Some("Old description"), Some("https://example.com/old")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.description.as_deref(), Some("Old description"));
        assert_eq!(set.url.as_deref(), Some("https://example.com/old"));
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn obs_package_arm_dry_run_plans_and_writes_nothing() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            PACKAGE_META,
        );
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let dry_run = DryRun::new(true);
        let set = client
            .set_meta(
                &MetaTarget::ObsPackage {
                    project: "home:scarabeus_iv".to_string(),
                    package: "foo".to_string(),
                },
                &fields(None, Some("https://example.com/new")),
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        // The merge keeps the current description: the dry-run
        // merge starts from the current meta, not an empty one.
        assert_eq!(set.description.as_deref(), Some("Old description"));
        assert_eq!(set.url.as_deref(), Some("https://example.com/new"));
        // The merge and the detection share one snapshot, so the
        // meta is read once.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set package meta of home:scarabeus_iv/foo".to_string()]
        );
    }

    #[test]
    fn gitea_arm_sets_description_and_website() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("New description", "https://example.com/systemd"),
        );
        let gitea = gitea_client(&http);
        let client = MetaClient::new(None, Some(&gitea));
        let target = MetaTarget::GiteaRepo {
            owner: "pool".to_string(),
            repo: "systemd".to_string(),
        };
        let set = client
            .set_meta(
                &target,
                &fields(Some("New description"), Some("https://example.com/systemd")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.backend, MetaBackend::Gitea);
        assert_eq!(set.target, target);
        assert_eq!(set.description.as_deref(), Some("New description"));
        assert_eq!(set.url.as_deref(), Some("https://example.com/systemd"));
        assert_eq!(
            http.patch_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                r#"{"description":"New description","website":"https://example.com/systemd"}"#
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn gitea_arm_dry_run_plans_and_patches_nothing() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let client = MetaClient::new(None, Some(&gitea));
        let dry_run = DryRun::new(true);
        let set = client
            .set_meta(
                &MetaTarget::GiteaRepo {
                    owner: "pool".to_string(),
                    repo: "systemd".to_string(),
                },
                &fields(Some("New description"), None),
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.description.as_deref(), Some("New description"));
        assert_eq!(set.url, None);
        assert!(http.patch_calls().is_empty());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: edit repository pool/systemd".to_string()]
        );
    }

    #[test]
    fn gitea_arm_sets_website_only() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("Old description", "https://example.com/systemd"),
        );
        let gitea = gitea_client(&http);
        let client = MetaClient::new(None, Some(&gitea));
        let target = MetaTarget::GiteaRepo {
            owner: "pool".to_string(),
            repo: "systemd".to_string(),
        };
        let set = client
            .set_meta(
                &target,
                &fields(None, Some("https://example.com/systemd")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.backend, MetaBackend::Gitea);
        assert_eq!(set.target, target);
        assert_eq!(set.description.as_deref(), Some("Old description"));
        assert_eq!(set.url.as_deref(), Some("https://example.com/systemd"));
        assert_eq!(
            http.patch_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                r#"{"website":"https://example.com/systemd"}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn gitea_arm_clears_description_with_an_empty_string() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("", "https://example.com/systemd"),
        );
        let gitea = gitea_client(&http);
        let client = MetaClient::new(None, Some(&gitea));
        let target = MetaTarget::GiteaRepo {
            owner: "pool".to_string(),
            repo: "systemd".to_string(),
        };
        let set = client
            .set_meta(
                &target,
                &MetaFields {
                    clear_description: true,
                    ..Default::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(set.backend, MetaBackend::Gitea);
        assert_eq!(set.description, None);
        assert_eq!(set.url.as_deref(), Some("https://example.com/systemd"));
        assert_eq!(
            http.patch_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                r#"{"description":""}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn gitea_arm_refuses_an_ignored_clear() {
        // The server echoed the old description after the clear:
        // the verification in `repo_edit` fails the write instead
        // of reporting the clear.
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("old description", "https://example.com/systemd"),
        );
        let gitea = gitea_client(&http);
        let client = MetaClient::new(None, Some(&gitea));
        let target = MetaTarget::GiteaRepo {
            owner: "pool".to_string(),
            repo: "systemd".to_string(),
        };
        let err = client
            .set_meta(
                &target,
                &MetaFields {
                    clear_description: true,
                    ..Default::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn set_meta_needs_at_least_one_field() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let err = client
            .set_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                &MetaFields::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_meta_refuses_an_empty_field() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let err = client
            .set_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                &fields(Some(""), None),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn set_meta_refuses_an_empty_url() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let client = MetaClient::new(Some(&obs), None);
        let err = client
            .set_meta(
                &MetaTarget::ObsProject {
                    project: "home:scarabeus_iv".to_string(),
                },
                &fields(None, Some("")),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn set_meta_without_an_arm_is_a_missing_credentials_error() {
        let client = MetaClient::new(None, None);
        for target in [
            MetaTarget::ObsProject {
                project: "home:scarabeus_iv".to_string(),
            },
            MetaTarget::ObsPackage {
                project: "home:scarabeus_iv".to_string(),
                package: "foo".to_string(),
            },
            MetaTarget::GiteaRepo {
                owner: "pool".to_string(),
                repo: "systemd".to_string(),
            },
        ] {
            let err = client
                .set_meta(
                    &target,
                    &fields(Some("New description"), None),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MissingCredentials);
            let message = err.to_string();
            let phrase = match target {
                MetaTarget::ObsProject { .. } => "cannot set meta on an OBS project",
                MetaTarget::ObsPackage { .. } => "cannot set meta on an OBS package",
                MetaTarget::GiteaRepo { .. } => "cannot set meta on a Gitea repository",
            };
            assert!(message.contains(phrase), "message: {message}");
        }
    }

    #[test]
    fn set_meta_without_an_arm_refuses_an_empty_write_as_invalid_input() {
        let client = MetaClient::new(None, None);
        for target in [
            MetaTarget::ObsProject {
                project: "home:scarabeus_iv".to_string(),
            },
            MetaTarget::ObsPackage {
                project: "home:scarabeus_iv".to_string(),
                package: "foo".to_string(),
            },
            MetaTarget::GiteaRepo {
                owner: "pool".to_string(),
                repo: "systemd".to_string(),
            },
        ] {
            // Validation runs before any arm runs: an empty write
            // is InvalidInput even with no arm configured, not
            // the missing-arm missing-credentials refusal — and
            // with no arm there is no call to make.
            for write in [MetaFields::default(), fields(Some(""), None)] {
                let err = client
                    .set_meta(
                        &target,
                        &write,
                        &DryRun::new(false),
                        DevelGuardBypass::Enforce,
                    )
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput);
            }
        }
    }
}
