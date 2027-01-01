//! The Factory devel-packages index: `pkgs/_meta/devel_packages`
//! in the `openSUSE/Factory` git repo on src.opensuse.org.
//!
//! When a Factory package's devel package is git-backed (scmsync),
//! the OBS package meta no longer carries its devel project — only
//! this file records it, as `<package> <devel project>` lines. The
//! index is the fallback for the devel-project read: the OBS meta
//! answers first, and only a package with no recorded devel falls
//! back to the file. A line with a single field names a package
//! with no devel project recorded in the file.

use std::collections::HashMap;
use std::sync::Arc;

use super::ObsClient;
use super::is_production_obs_base;
use crate::auth::{
    Credentials, EnvGiteaAuth, FileReader, VarLookup, alias_for_url, resolve_gitea_bearer_for_url,
    resolve_gitea_for_instance_optional,
};
use crate::config;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::valid_obs_name;

/// The index, as the Gitea raw-file leaf serves it: the default
/// branch, no ref — the same URL `gitea raw-file openSUSE Factory
/// pkgs/_meta/devel_packages` reads.
pub const DEVEL_PACKAGES_URL: &str =
    "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages";

/// The Gitea instance serving the index: the credential
/// resolution target for the fetch.
const DEVEL_PACKAGES_GITEA_URL: &str = "https://src.opensuse.org";

/// Resolve the Gitea token for the index fetch strictly from
/// the environment and config file: the matching alias's
/// variables, the plain variables when src.opensuse.org is
/// the configured Gitea default, or the dual-host account —
/// an alias naming the production OBS host, whose alias
/// variables carry the Gitea token — when src.opensuse.org is
/// the configured default. Nothing configured refuses
/// `MissingCredentials`; a token configured for another
/// instance is never forwarded.
fn resolve_devel_packages_credentials() -> Result<Credentials, GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let effective = config::effective_config(&file_config)?;
    let default_url = effective
        .config
        .gitea_url
        .as_deref()
        .unwrap_or(config::DEFAULT_GITEA_URL)
        .to_string();
    // Snapshot every name either resolution can read — plain,
    // the src.opensuse.org alias's, and the production-OBS
    // alias's (the dual-host account) — so both see one
    // consistent environment.
    let mut names =
        EnvGiteaAuth::snapshot_names_for_url(DEVEL_PACKAGES_GITEA_URL, &file_config.instances)?;
    if let Some(alias) = alias_for_url(super::OBS_API_BASE, &file_config.instances)? {
        let (token_var, token_file_var) = crate::auth::gitea_alias_vars(alias);
        names.push(token_var);
        names.push(token_file_var);
    }
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let env = crate::auth::snapshot_env(&refs)?;
    resolve_devel_packages_credentials_with(
        default_url.as_str(),
        &file_config.instances,
        &|name| env.get(name).cloned(),
        &crate::auth::read_secret_file_production,
    )
}

/// The consult-time resolution over an explicit environment:
/// the strict per-URL Gitea resolution for src.opensuse.org
/// first; when nothing is configured for it, the dual-host
/// account — an alias naming the production OBS host carries
/// the Gitea token in its alias variables, the form
/// `--instance <alias>` selects on the Gitea leaves. A token
/// configured for another instance still refuses to forward,
/// and nothing configured anywhere refuses
/// `MissingCredentials`.
fn resolve_devel_packages_credentials_with(
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Credentials, GeectlError> {
    match resolve_gitea_bearer_for_url(
        DEVEL_PACKAGES_GITEA_URL,
        default_url,
        instances,
        vars,
        read_file,
    ) {
        Ok(credentials) => Ok(credentials),
        Err(err) if err.kind() == ErrorKind::MissingCredentials => {
            // The dual-host alias token pairs with the
            // configured Gitea host, like `--instance` on the
            // Gitea leaves: it is this index's token only when
            // that host is src.opensuse.org. Another default
            // means the alias token belongs there and is never
            // forwarded here.
            if crate::auth::same_api_url(default_url, DEVEL_PACKAGES_GITEA_URL)?
                && let Some(alias) = alias_for_url(super::OBS_API_BASE, instances)?
                && let Some(credentials) =
                    resolve_gitea_for_instance_optional(alias, instances, vars, read_file)?
            {
                return Ok(credentials);
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

/// The parsed Factory devel-packages index: `(package, devel
/// project)` pairs, the package itself when the file maps no
/// devel project for it.
pub(crate) type DevelPackagesIndex = HashMap<String, Option<String>>;

/// Parse the index body into `(package, devel project)` pairs: a
/// two-field line maps the package to its devel project, a
/// one-field line names a package with no devel project recorded.
/// A blank line, a line with more than two fields, a duplicate
/// package, or a name that is not a valid OBS name is unexpected
/// server data, never a skipped line.
pub(crate) fn parse_devel_packages(body: &str) -> Result<DevelPackagesIndex, GeectlError> {
    if body.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            "empty devel_packages index",
        ));
    }
    let mut entries: DevelPackagesIndex = HashMap::new();
    for (index, line) in body.lines().enumerate() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (package, devel) = match fields.len() {
            1 => {
                let package = fields[0];
                if !valid_obs_name(package) {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "invalid OBS package name in devel_packages line {}: {package:?}",
                            index + 1
                        ),
                    ));
                }
                (package.to_string(), None)
            }
            2 => {
                let (package, project) = (fields[0], fields[1]);
                for (label, value) in [("package", package), ("project", project)] {
                    if !valid_obs_name(value) {
                        return Err(GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "invalid OBS {label} name in devel_packages line {}: {value:?}",
                                index + 1
                            ),
                        ));
                    }
                }
                (package.to_string(), Some(project.to_string()))
            }
            _ => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!("unexpected devel_packages line {}: {line:?}", index + 1),
                ));
            }
        };
        if entries.insert(package.clone(), devel).is_some() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("duplicate package in devel_packages: {package:?}"),
            ));
        }
    }
    Ok(entries)
}

impl<'a> ObsClient<'a> {
    /// Fetch and parse the index: an authenticated Gitea API
    /// raw read, with the injected Gitea token or one resolved
    /// strictly at consult time — a missing token refuses
    /// `MissingCredentials` before any fetch, like the raw-file
    /// leaf. The OBS credentials are never attached: they
    /// belong to the OBS host. The index exists only for the real
    /// Factory: a client for another OBS instance reads an empty
    /// index without fetching — the file names the real Factory's
    /// mappings, never a foreign instance's. The production base
    /// is recognized by scheme and host, case-insensitively and
    /// ignoring the default https port, so
    /// `https://api.opensuse.org:443` and
    /// `https://API.OPENSUSE.ORG` are the production instance,
    /// not a foreign one. The first successful
    /// read is fetched once and shared: every consultation in one
    /// filing reads the same parsed index, so a lookup never
    /// clones the whole file. A failed fetch is an error and
    /// memoizes nothing, so the next consultation fetches again.
    /// The memo is a `OnceLock`, which has no lock to poison;
    /// the fetch runs outside it and the first stored parse
    /// wins, so a racing consultation may fetch twice.
    pub(crate) fn devel_packages_index(&self) -> Result<Arc<DevelPackagesIndex>, GeectlError> {
        if !is_production_obs_base(&self.base) {
            return Ok(Arc::new(HashMap::new()));
        }
        if let Some(index) = self.devel_packages_memo.get() {
            return Ok(index.clone());
        }
        let credentials = match &self.devel_packages_credentials {
            Some(credentials) => credentials.clone(),
            None => resolve_devel_packages_credentials()?,
        };
        let body = self.http.get_with(DEVEL_PACKAGES_URL, &credentials)?;
        let index = Arc::new(parse_devel_packages(&body)?);
        Ok(self.devel_packages_memo.get_or_init(|| index).clone())
    }

    /// Look one Factory package up in the index: the recorded devel
    /// project and the package itself when the file maps it, None
    /// when the file carries no mapping for it. The index is a
    /// map, so the lookup never scans the file. The lookup is the
    /// fallback behind the devel-project read, never a first read:
    /// callers check the OBS meta first and consult the file only
    /// when the meta records no devel.
    pub fn devel_packages_lookup(
        &self,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        if !valid_obs_name(package) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS package name: {package:?}"),
            ));
        }
        Ok(self
            .devel_packages_index()?
            .get(package)
            .and_then(|devel| devel.as_ref())
            .map(|project| (project.clone(), package.to_string())))
    }

    /// The recorded devel pair for a package whose meta the
    /// caller already read: the meta's `<devel>` when present,
    /// else, for a Factory package, the devel-packages index
    /// entry. A failed index read propagates: the route is
    /// unknown, never silently no devel. Branch source
    /// resolution shares this precedence so the OBS and git
    /// branch paths cannot drift.
    pub(crate) fn recorded_devel(
        &self,
        project: &str,
        package: &str,
        meta_devel: Option<&(String, String)>,
    ) -> Result<Option<(String, String)>, GeectlError> {
        if let Some((devel_project, devel_package)) = meta_devel {
            // Both halves come from network XML: a devel name
            // that is not a valid OBS name is unexpected server
            // data, never a route to name or follow.
            for (label, value) in [("project", devel_project), ("package", devel_package)] {
                if !valid_obs_name(value) {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!("invalid OBS {label} name: {value:?}"),
                    ));
                }
            }
            return Ok(Some((devel_project.clone(), devel_package.clone())));
        }
        if project == super::FACTORY_PROJECT {
            return self.devel_packages_lookup(package);
        }
        Ok(None)
    }

    /// Whether `source_project` is a known devel project of
    /// `openSUSE:Factory`: named in the Factory `OSRT:Config`
    /// `devel-whitelist`, or a value in the Factory
    /// devel-packages mapping. This is the membership upstream
    /// check_source requires before accepting a Factory filing
    /// with no recorded devel; a plausible devel-shaped name is
    /// not membership. A config or index read failure is an
    /// error, never `false` or `true`: membership is unproven
    /// and the caller fails closed. On a non-production OBS
    /// base the devel-packages index is empty by design (it
    /// names the real Factory's mappings), so mapping
    /// membership answers `false` there and only the
    /// whitelist can answer `true`.
    pub fn is_known_factory_devel_project(
        &self,
        source_project: &str,
    ) -> Result<bool, GeectlError> {
        if !valid_obs_name(source_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {source_project:?}"),
            ));
        }
        let config = self.sle_routing_config("openSUSE:Factory")?;
        if config
            .devel_whitelist
            .iter()
            .any(|entry| entry == source_project)
        {
            return Ok(true);
        }
        Ok(self
            .devel_packages_index()?
            .values()
            .any(|devel| devel.as_deref() == Some(source_project)))
    }

    /// Whether `project`/`package` is git-backed, or None when
    /// the status cannot be determined: the meta read is
    /// authenticated, so a 404 here means the package is absent
    /// or hidden from the authenticated caller — its git-backed
    /// status is unknown,
    /// never a proven not-git-backed. Any other failed read is
    /// an error, never None. Callers that refuse on git-backed
    /// must treat None as unknown and fail closed.
    pub fn package_git_backed_or_unknown(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<bool>, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // The meta read is authenticated, so a 404 here always
        // means the package is absent or hidden from the
        // authenticated caller: unknown, and the refusing caller
        // decides on None. A 410 is gone
        // for good and stays an error.
        let meta = match self.package_meta(project, package) {
            Ok(meta) => meta,
            Err(err) if err.status() == Some(404) => return Ok(None),
            Err(err) => return Err(err),
        };
        Ok(Some(
            self.package_scmsync(meta.scmsync, project, package)?
                .is_some(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    #[test]
    fn parse_devel_packages_maps_two_field_lines() {
        let entries =
            parse_devel_packages("hwdata devel:openSUSE:Factory\ncppi devel:openSUSE:Factory\n")
                .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries.get("hwdata"),
            Some(&Some("devel:openSUSE:Factory".to_string()))
        );
        assert_eq!(
            entries.get("cppi"),
            Some(&Some("devel:openSUSE:Factory".to_string()))
        );
    }

    #[test]
    fn parse_devel_packages_one_field_line_has_no_devel() {
        let entries = parse_devel_packages("000package-groups\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries.get("000package-groups"), Some(&None));
    }

    #[test]
    fn parse_devel_packages_rejects_a_blank_line() {
        let err = parse_devel_packages("foo devel:tools\n\n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_devel_packages_rejects_three_fields() {
        let err = parse_devel_packages("foo bar baz\n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_devel_packages_rejects_a_duplicate_package() {
        let err = parse_devel_packages("foo devel:tools\nfoo devel:other\n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("duplicate package"));
    }

    #[test]
    fn parse_devel_packages_rejects_an_invalid_name() {
        let err = parse_devel_packages("foo/bar devel:tools\n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_devel_packages_rejects_an_empty_body() {
        let err = parse_devel_packages("").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        let err = parse_devel_packages("  \n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn devel_packages_lookup_finds_a_mapping() {
        let http = FakeHttp::new().with_get(
            DEVEL_PACKAGES_URL,
            "hwdata devel:openSUSE:Factory\ncppi devel:openSUSE:Factory\n",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.devel_packages_lookup("hwdata").unwrap(),
            Some(("devel:openSUSE:Factory".to_string(), "hwdata".to_string()))
        );
    }

    #[test]
    fn known_factory_devel_project_membership() {
        // Whitelisted and mapping-value sources are members; a
        // plausible unknown is not.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_attribute/OSRT:Config",
                "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>devel-whitelist = server:monitoring:glitchtip\n</value></attribute></attributes>",
            )
            .with_get(DEVEL_PACKAGES_URL, "foo devel:languages:python\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .is_known_factory_devel_project("server:monitoring:glitchtip")
                .unwrap()
        );
        assert!(
            client
                .is_known_factory_devel_project("devel:languages:python")
                .unwrap()
        );
        assert!(
            !client
                .is_known_factory_devel_project("devel:unknown")
                .unwrap()
        );
    }

    #[test]
    fn known_factory_devel_project_unreadable_config_errors() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .is_known_factory_devel_project("devel:tools")
                .is_err()
        );
    }

    #[test]
    fn devel_packages_lookup_authenticates_with_the_gitea_token() {
        // The index is a Gitea API raw read: the fetch carries
        // the injected Gitea Bearer token, never no credentials
        // and never the OBS credentials.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:tools\n");
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_gitea_credentials(Credentials::Bearer {
                token: "gitea-token".into(),
            })
            .unwrap();
        assert_eq!(
            client.devel_packages_lookup("hwdata").unwrap(),
            Some(("devel:tools".to_string(), "hwdata".to_string()))
        );
        assert_eq!(
            http.get_calls(),
            vec![(DEVEL_PACKAGES_URL.to_string(), true)]
        );
        assert_eq!(
            http.get_bearer_tokens(),
            vec![(
                DEVEL_PACKAGES_URL.to_string(),
                Some("gitea-token".to_string())
            )]
        );
    }

    #[test]
    fn with_gitea_credentials_refuses_a_non_bearer_credential() {
        let http = FakeHttp::new();
        let result = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_gitea_credentials(Credentials::None);
        match result {
            Ok(_) => panic!("a non-Bearer credential must be refused"),
            Err(err) => assert_eq!(err.kind(), ErrorKind::MissingCredentials),
        }
        assert!(http.get_calls().is_empty());
    }

    fn resolve_with(
        default_url: &str,
        instances: &[(String, String)],
        vars: &[(&str, &str)],
    ) -> Result<Credentials, GeectlError> {
        let map: std::collections::HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        resolve_devel_packages_credentials_with(
            default_url,
            instances,
            &|name| map.get(name).cloned(),
            &|_| Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        )
    }

    #[test]
    fn devel_packages_resolve_refuses_when_nothing_is_configured() {
        let err = resolve_with("https://src.opensuse.org", &[], &[]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn devel_packages_resolve_never_forwards_another_instances_token() {
        let err = resolve_with(
            "https://gitea.example.org",
            &[],
            &[("GEECTL_GITEA_TOKEN", "other-token")],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
    }

    #[test]
    fn devel_packages_resolve_uses_the_dual_host_alias_token() {
        // The flagged-alias form: the alias names the production
        // OBS host and carries the Gitea token in its alias
        // variables; no plain token is configured.
        let instances = vec![("live".to_string(), "https://api.opensuse.org".to_string())];
        let credentials = resolve_with(
            "https://src.opensuse.org",
            &instances,
            &[("GEECTL_GITEA_TOKEN_LIVE", "alias-token")],
        )
        .unwrap();
        match credentials {
            Credentials::Bearer { token } => assert_eq!(token, "alias-token"),
            _ => panic!("the alias token resolves as a Bearer credential"),
        }
    }

    #[test]
    fn devel_packages_resolve_dual_host_token_never_forwards_to_another_default() {
        // The dual-host alias token pairs with the configured
        // Gitea host: when that host is not src.opensuse.org it
        // belongs there, with or without a plain token beside
        // it — both configurations refuse, neither forwards.
        let instances = vec![("live".to_string(), "https://api.opensuse.org".to_string())];
        let err = resolve_with(
            "https://gitea.example.org",
            &instances,
            &[("GEECTL_GITEA_TOKEN_LIVE", "alias-token")],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let err = resolve_with(
            "https://gitea.example.org",
            &instances,
            &[
                ("GEECTL_GITEA_TOKEN", "plain-token"),
                ("GEECTL_GITEA_TOKEN_LIVE", "alias-token"),
            ],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
    }

    #[test]
    fn devel_packages_lookup_miss_is_none() {
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(client.devel_packages_lookup("missing").unwrap(), None);
    }

    #[test]
    fn devel_packages_lookup_one_field_line_is_none() {
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "foo\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(client.devel_packages_lookup("foo").unwrap(), None);
    }

    #[test]
    fn devel_packages_lookup_rejects_an_invalid_name_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.devel_packages_lookup("foo/bar").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn package_git_backed_or_unknown_true_from_meta_scmsync() {
        // The meta carries the scmsync URL: no obsinfo read.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta",
            "<package name=\"hwdata\" project=\"devel:openSUSE:Factory\"><scmsync>https://src.opensuse.org/openSUSE/hwdata#main</scmsync></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_git_backed_or_unknown("devel:openSUSE:Factory", "hwdata")
                .unwrap(),
            Some(true)
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta".to_string(),
                true
            )]
        );
    }

    #[test]
    fn package_git_backed_or_unknown_true_from_obsinfo() {
        // No scmsync in the meta, but the obsinfo file carries a
        // usable url and revision.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta",
                "<package name=\"hwdata\" project=\"devel:openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/openSUSE/hwdata\nrevision: main\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_git_backed_or_unknown("devel:openSUSE:Factory", "hwdata")
                .unwrap(),
            Some(true)
        );
    }

    #[test]
    fn package_git_backed_or_unknown_false_without_scmsync() {
        // No scmsync in the meta and no obsinfo file: not
        // git-backed.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta",
                "<package name=\"hwdata\" project=\"devel:openSUSE:Factory\"></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_git_backed_or_unknown("devel:openSUSE:Factory", "hwdata")
                .unwrap(),
            Some(false)
        );
    }
    #[test]
    fn package_git_backed_or_unknown_is_unknown_on_not_found() {
        // With credentials the authenticated read answers for
        // this caller: a 404 there means the package is absent
        // or hidden from this caller, so its git-backed status
        // is unknown — None, never a proven not-git-backed. The
        // caller that refuses on git-backed decides on None and
        // fails closed.
        let http = FakeHttp::new().with_get_error_status(
            "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta",
            ErrorKind::NotFound,
            404,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_git_backed_or_unknown("devel:openSUSE:Factory", "hwdata")
                .unwrap(),
            None
        );
    }

    #[test]
    fn package_git_backed_or_unknown_gone_meta_is_an_error() {
        // A 410 meta is gone for good, not an absent package the
        // caller cannot see: it stays an error, never unknown
        // and never not-git-backed.
        let http = FakeHttp::new().with_get_error_status(
            "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta",
            ErrorKind::NotFound,
            410,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .package_git_backed_or_unknown("devel:openSUSE:Factory", "hwdata")
            .unwrap_err();
        assert_eq!(err.status(), Some(410));
    }

    #[test]
    fn package_git_backed_or_unknown_rejects_an_invalid_name_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .package_git_backed_or_unknown("devel:openSUSE:Factory", "foo/bar")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn devel_packages_index_is_empty_without_fetch_on_a_foreign_base() {
        // The index exists only for the real Factory: a foreign
        // instance reads an empty index and performs no fetch —
        // the file would answer with another system's mappings.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.example.com",
            basic_credentials(),
        )
        .unwrap();
        assert!(client.devel_packages_index().unwrap().is_empty());
        assert!(http.get_calls().is_empty());
        assert_eq!(client.devel_packages_lookup("hwdata").unwrap(), None);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn devel_packages_index_fetches_for_the_real_base_with_a_trailing_slash() {
        // A trailing slash is stripped at construction, so the
        // real base still reads the index.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org/",
            basic_credentials(),
        )
        .unwrap();
        let index = client.devel_packages_index().unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(
            index.get("hwdata"),
            Some(&Some("devel:openSUSE:Factory".to_string()))
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn devel_packages_index_fetches_for_the_real_base_with_an_explicit_port() {
        // The default https port does not change which instance the
        // base names, so the real base still reads the index.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org:443",
            basic_credentials(),
        )
        .unwrap();
        let index = client.devel_packages_index().unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn devel_packages_index_fetches_for_the_real_base_spelled_uppercase() {
        // Host case does not change which instance the base names,
        // so the real base still reads the index.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://API.OPENSUSE.ORG",
            basic_credentials(),
        )
        .unwrap();
        let index = client.devel_packages_index().unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn devel_packages_index_stays_empty_for_a_foreign_base_with_a_port() {
        // A foreign host stays foreign with the default port on it:
        // the port strip must not promote another instance.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.example.com:443",
            basic_credentials(),
        )
        .unwrap();
        assert!(client.devel_packages_index().unwrap().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn devel_packages_index_fetches_once_per_client() {
        // One client shares one fetch across its consultations:
        // a second index read and a lookup reuse the memo.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let first = client.devel_packages_index().unwrap();
        let second = client.devel_packages_index().unwrap();
        // One fetch, one parsed index: both reads share the
        // same allocation.
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(
            client.devel_packages_lookup("hwdata").unwrap(),
            Some(("devel:openSUSE:Factory".to_string(), "hwdata".to_string()))
        );
        assert_eq!(http.get_calls().len(), 1);
    }
}
