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

use super::is_production_obs_base;
use super::ObsClient;
use crate::auth::Credentials;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::valid_obs_name;

/// The index, as the Gitea raw-file leaf serves it: the default
/// branch, no ref — the same URL `gitea raw-file openSUSE Factory
/// pkgs/_meta/devel_packages` reads.
pub const DEVEL_PACKAGES_URL: &str =
    "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages";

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
    /// Fetch and parse the index: a public read, no credentials —
    /// the file is world-readable, like the raw-file leaf serves
    /// it unauthenticated. The index exists only for the real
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
        let body = self.http.get_with(DEVEL_PACKAGES_URL, &Credentials::None)?;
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

    /// Whether `project`/`package` is git-backed (scmsync): the
    /// meta's `<scmsync>` when present, else the `_scmsync.obsinfo`
    /// URL — the same read `package_scmsync` performs. The meta
    /// read takes the route the credentials allow: the
    /// authenticated read when credentials are held, the public
    /// read otherwise. A package the caller cannot see answers
    /// NotFound, which reads as not git-backed: the check only
    /// ever suppresses a hint or refuses a filing for a package
    /// the caller can read, and an absent package fails elsewhere
    /// on its own terms. That reading is only sound when the
    /// status is knowable — without credentials a NotFound proves
    /// nothing, so callers that must not plan on an unknown
    /// answer use [`ObsClient::package_git_backed_or_unknown`]
    /// and fail closed on None.
    pub fn package_git_backed(&self, project: &str, package: &str) -> Result<bool, GeectlError> {
        Ok(self
            .package_git_backed_or_unknown(project, package)?
            .unwrap_or(false))
    }

    /// Whether `project`/`package` is git-backed, or None when
    /// the status cannot be determined: without credentials the
    /// meta read is public, and a package the caller cannot see
    /// answers NotFound — which proves nothing, since the package
    /// may be git-backed behind the hidden meta. With credentials
    /// the authenticated read answers for this caller, so a
    /// NotFound there reads as not git-backed, like
    /// [`ObsClient::package_git_backed`]. Any other failed read
    /// is an error, never None. Callers that refuse on
    /// git-backed must treat None as unknown and fail closed.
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
        let authed = self.has_auth();
        let meta = match if authed {
            self.package_meta_authenticated(project, package)
        } else {
            self.package_meta(project, package)
        } {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound && !authed => return Ok(None),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Some(false)),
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
    use crate::obs::test_support::{basic_credentials, FakeHttp};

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
        let client = ObsClient::new(&http);
        assert_eq!(
            client.devel_packages_lookup("hwdata").unwrap(),
            Some(("devel:openSUSE:Factory".to_string(), "hwdata".to_string()))
        );
    }

    #[test]
    fn devel_packages_lookup_miss_is_none() {
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::new(&http);
        assert_eq!(client.devel_packages_lookup("missing").unwrap(), None);
    }

    #[test]
    fn devel_packages_lookup_one_field_line_is_none() {
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "foo\n");
        let client = ObsClient::new(&http);
        assert_eq!(client.devel_packages_lookup("foo").unwrap(), None);
    }

    #[test]
    fn devel_packages_lookup_rejects_an_invalid_name_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::new(&http);
        let err = client.devel_packages_lookup("foo/bar").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn package_git_backed_true_from_meta_scmsync() {
        // The meta carries the scmsync URL: no obsinfo read.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta",
            "<package name=\"hwdata\" project=\"devel:openSUSE:Factory\"><scmsync>https://src.opensuse.org/openSUSE/hwdata#main</scmsync></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client
            .package_git_backed("devel:openSUSE:Factory", "hwdata")
            .unwrap());
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta".to_string(),
                true
            )]
        );
    }

    #[test]
    fn package_git_backed_true_from_obsinfo() {
        // No scmsync in the meta, but the obsinfo file carries a
        // usable url and revision.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/public/source/devel:openSUSE:Factory/hwdata/_meta",
                "<package name=\"hwdata\" project=\"devel:openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/public/source/devel:openSUSE:Factory/hwdata/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/openSUSE/hwdata\nrevision: main\n",
            );
        let client = ObsClient::new(&http);
        assert!(client
            .package_git_backed("devel:openSUSE:Factory", "hwdata")
            .unwrap());
    }

    #[test]
    fn package_git_backed_false_without_scmsync() {
        // No scmsync in the meta and no obsinfo file: not
        // git-backed.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/public/source/devel:openSUSE:Factory/hwdata/_meta",
                "<package name=\"hwdata\" project=\"devel:openSUSE:Factory\"></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/public/source/devel:openSUSE:Factory/hwdata/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = ObsClient::new(&http);
        assert!(!client
            .package_git_backed("devel:openSUSE:Factory", "hwdata")
            .unwrap());
    }

    #[test]
    fn package_git_backed_missing_package_is_false() {
        // A package the caller cannot see answers NotFound, which
        // reads as not git-backed: the check only ever suppresses
        // a hint or refuses a filing for a package the caller can
        // read.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/public/source/devel:openSUSE:Factory/hwdata/_meta",
            ErrorKind::NotFound,
        );
        let client = ObsClient::new(&http);
        assert!(!client
            .package_git_backed("devel:openSUSE:Factory", "hwdata")
            .unwrap());
    }

    #[test]
    fn package_git_backed_or_unknown_is_none_without_credentials_on_not_found() {
        // Without credentials the meta read is public: a package
        // the caller cannot see answers NotFound, which proves
        // nothing — the package may be git-backed behind the
        // hidden meta.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/public/source/devel:openSUSE:Factory/hwdata/_meta",
            ErrorKind::NotFound,
        );
        let client = ObsClient::new(&http);
        assert_eq!(
            client
                .package_git_backed_or_unknown("devel:openSUSE:Factory", "hwdata")
                .unwrap(),
            None
        );
    }

    #[test]
    fn package_git_backed_or_unknown_is_false_with_credentials_on_not_found() {
        // With credentials the authenticated read answers for
        // this caller: a NotFound there reads as not git-backed,
        // like package_git_backed.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta",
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
    fn package_git_backed_rejects_an_invalid_name_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::new(&http);
        let err = client
            .package_git_backed("devel:openSUSE:Factory", "foo/bar")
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
        let client = ObsClient::with_base(&http, "https://api.example.com").unwrap();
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
        let client = ObsClient::with_base(&http, "https://api.opensuse.org/").unwrap();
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
        let client = ObsClient::with_base(&http, "https://api.opensuse.org:443").unwrap();
        let index = client.devel_packages_index().unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn devel_packages_index_fetches_for_the_real_base_spelled_uppercase() {
        // Host case does not change which instance the base names,
        // so the real base still reads the index.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_base(&http, "https://API.OPENSUSE.ORG").unwrap();
        let index = client.devel_packages_index().unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn devel_packages_index_stays_empty_for_a_foreign_base_with_a_port() {
        // A foreign host stays foreign with the default port on it:
        // the port strip must not promote another instance.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::with_base(&http, "https://api.example.com:443").unwrap();
        assert!(client.devel_packages_index().unwrap().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn devel_packages_index_fetches_once_per_client() {
        // One client shares one fetch across its consultations:
        // a second index read and a lookup reuse the memo.
        let http = FakeHttp::new().with_get(DEVEL_PACKAGES_URL, "hwdata devel:openSUSE:Factory\n");
        let client = ObsClient::new(&http);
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
