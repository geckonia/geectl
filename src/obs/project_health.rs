//! Project health aging read: the `broken`/`unresolvable` packages
//! of one project, with the age inputs a consumer needs to judge
//! how long they have been that way.
//!
//! The leaf composes existing typed reads — the build-results
//! matrix ([`ObsClient::results`]), the latest job per cell
//! ([`ObsClient::job_history`]) and the latest source revision per
//! package ([`ObsClient::package_log`]) — and adds no new wire
//! parsing of its own. Rebuild triggers and aging thresholds are
//! consumer policy, not this leaf: it reports state and timestamps,
//! never a verdict.
//!
//! Fail-closed: any unread input (matrix, job history, source log),
//! a cell belonging to another project or outside the requested
//! repository/architecture filter, a requested repository or
//! architecture with no cell in the matrix (a typo'd filter is
//! unread scope, never a healthy empty report), a duplicated cell
//! or package status, or a job entry naming another cell fails
//! the whole read (an entry omitting repository/arch is the
//! server's normal per-cell shape: the request path scopes it). A partial page that reads as "the
//! rest is healthy" is exactly the failure this leaf exists to
//! prevent. An age input the server simply does not have (no job
//! ever ran, no source revision time, or a zero timestamp/revision
//! — the server's no-value shape, not the epoch) is `None` on the
//! row — explicitly unknown, never zero.

use super::ObsClient;
use super::ResultsQuery;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::valid_obs_name;
use std::collections::{BTreeSet, HashMap};

/// Page size when the query names none.
const DEFAULT_LIMIT: usize = 100;
/// Largest page the leaf serves: each row costs up to two further
/// reads (latest job, latest source revision), so the page bounds
/// the read volume.
const MAX_LIMIT: usize = 500;

/// The package codes this leaf surfaces: sources that do not build
/// (`broken`) and dependencies that do not resolve
/// (`unresolvable`). Other codes (`failed`, `disabled`, waiting
/// states) are the results matrix's business, not an aging report.
const HEALTH_CODES: [&str; 2] = ["broken", "unresolvable"];

/// Query options for [`ObsClient::project_health`].
#[derive(Debug, Default, Clone)]
pub struct ProjectHealthQuery {
    /// Only these repositories (one filter per entry). Each
    /// requested repository must have a cell in the matrix: one
    /// with none (a typo, or no such repository/architecture
    /// combination) fails the read instead of reporting an empty,
    /// healthy scope.
    pub repositories: Vec<String>,
    /// Only these architectures (one filter per entry), with the
    /// same must-have-a-cell rule as `repositories`.
    pub arches: Vec<String>,
    /// Page size: at most this many rows. None reads the default
    /// page (100); 0 and anything over 500 are invalid input, so a
    /// page always bounds the follow-up reads it triggers.
    pub limit: Option<usize>,
    /// Rows to skip before the page, in the leaf's deterministic
    /// (package, repository, arch) order. Age inputs are read for
    /// the page's rows only, never for skipped rows.
    pub offset: usize,
    /// The instant ages are computed against (unix time). None
    /// reads the system clock; a caller judging several projects
    /// against one instant — or a test — pins it.
    pub now_unix: Option<u64>,
}

/// One page of a project's health aging read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHealth {
    /// The project read.
    pub project: String,
    /// The matrix state hash the rows were read at, if the server
    /// sent one: pass it to a later matrix poll to notice change.
    pub state: Option<String>,
    /// Every `broken`/`unresolvable` row in scope, before paging:
    /// `total` greater than `offset + rows.len()` means more pages.
    pub total: usize,
    /// The offset this page starts at.
    pub offset: usize,
    /// The page size bound this page was read under.
    pub limit: usize,
    /// The offset of the next page, or None when this page ends
    /// the report.
    pub next_offset: Option<usize>,
    /// The instant row ages were computed against (unix time).
    pub now_unix: u64,
    /// The page's rows, in (package, repository, arch) order.
    pub rows: Vec<ProjectHealthRow>,
}

/// One `broken`/`unresolvable` package in one
/// repository/architecture cell, with its age inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHealthRow {
    /// The package (a multibuild flavor rides as `pkg:flavor`).
    pub package: String,
    /// The repository the cell belongs to.
    pub repository: String,
    /// The architecture the cell belongs to.
    pub arch: String,
    /// The package's build code: `broken` or `unresolvable`.
    pub code: String,
    /// The server's detail text for the package (e.g. the missing
    /// dependency), if any.
    pub details: Option<String>,
    /// The cell's own build state, which can differ from the
    /// package code (a `broken` repository around it).
    pub cell_code: String,
    /// The cell is marked for re-scheduling: its state may already
    /// be stale, so the row is a lead, not a settled fact.
    pub cell_dirty: bool,
    /// The latest completed job's result code for this cell, or
    /// None when no job ever ran there (the usual `broken` shape:
    /// the scheduler never got a job to run).
    pub last_job_code: Option<String>,
    /// When that job ended (unix time), if it carries an end time.
    /// A zero end time is the server's no-value shape and reads as
    /// None, never as the epoch.
    pub last_job_endtime: Option<u64>,
    /// `now_unix - last_job_endtime`, or None when there is no end
    /// time to age from — including an end time ahead of
    /// `now_unix` (clock skew is reported by the raw timestamp,
    /// never as a negative or zero age).
    pub last_job_age_secs: Option<u64>,
    /// The package's latest source revision number, or None when
    /// the source history is empty or its revision is zero (the
    /// no-value shape). For a multibuild flavor this is the base
    /// package's revision.
    pub source_rev: Option<u64>,
    /// When that revision was committed (unix time), if recorded;
    /// a zero time reads as None, never as the epoch.
    pub source_time: Option<u64>,
    /// `now_unix - source_time`, with the same unknown rules as
    /// [`ProjectHealthRow::last_job_age_secs`].
    pub source_age_secs: Option<u64>,
}

/// A server timestamp as a known instant: zero is the no-value
/// shape, so it reads as absent, never as the epoch.
fn known_timestamp(timestamp: Option<u64>) -> Option<u64> {
    timestamp.filter(|time| *time != 0)
}

/// Age of `timestamp` at `now`: None for an absent or zero
/// timestamp and for one ahead of `now`, never a wrapped or
/// clamped value.
fn age_secs(now: u64, timestamp: Option<u64>) -> Option<u64> {
    known_timestamp(timestamp).and_then(|time| now.checked_sub(time))
}

/// The source package behind a matrix status name: a multibuild
/// flavor (`pkg:flavor`) shares the base package's source history.
/// A trailing colon with no flavor names no flavor, so the whole
/// name stands and the source read judges it.
fn source_package(package: &str) -> &str {
    match package.split_once(':') {
        Some((base, flavor)) if !base.is_empty() && !flavor.is_empty() => base,
        _ => package,
    }
}

impl ObsClient<'_> {
    /// Read one page of `project`'s health aging report: every
    /// `broken`/`unresolvable` package cell (multibuild flavors
    /// expanded into their own rows), in deterministic (package,
    /// repository, arch) order, each row carrying its age inputs —
    /// the latest completed job for the cell and the package's
    /// latest source revision, with ages against `now_unix`.
    ///
    /// Bounded: the matrix is one read; job and source reads run
    /// for the page's rows only (source reads deduplicate per
    /// package), and the page size is capped. Paging is by offset
    /// over the sorted rows, so a consumer walks `next_offset`
    /// until it is None; the matrix can move between pages, and
    /// the state hash on each page says whether it did.
    ///
    /// Fail-closed: an unread matrix, job history or source log, a
    /// cell from another project or outside the requested filter,
    /// a requested repository/architecture with no cell, a
    /// duplicated cell or package status, or a job entry naming
    /// another cell fails the whole read — never a
    /// partial page. Unknown age inputs are `None` on the row.
    /// Requires OBS credentials, like every read on this client.
    pub fn project_health(
        &self,
        project: &str,
        query: &ProjectHealthQuery,
    ) -> Result<ProjectHealth, GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        for (label, values) in [
            ("repository", &query.repositories),
            ("architecture", &query.arches),
        ] {
            for value in values {
                if !valid_obs_name(value) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid OBS {label} name: {value:?}"),
                    ));
                }
            }
        }
        let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
        if limit == 0 || limit > MAX_LIMIT {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid project health limit: {limit} (1..={MAX_LIMIT})"),
            ));
        }
        let now_unix = match query.now_unix {
            Some(now) => now,
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .map_err(|_| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        "system clock is before the unix epoch".to_string(),
                    )
                })?,
        };
        let matrix = self.results(
            project,
            &ResultsQuery {
                repositories: query.repositories.clone(),
                arches: query.arches.clone(),
                // Multibuild flavors expand into their own rows,
                // following local links so a locally linked
                // package's flavors surface too, not just its
                // base status.
                multibuild: true,
                locallink: true,
                ..ResultsQuery::default()
            },
        )?;
        // Collect the unhealthy rows first, sorted and deduplicated
        // by identity, so paging is deterministic and the follow-up
        // reads below touch only the page.
        // Every requested repository/architecture must have a cell
        // in the matrix. The server answers a typo'd filter with
        // an empty (or partial) resultlist, and that unread scope
        // must fail closed, never read as total 0, healthy.
        for (label, values, present) in [
            (
                "repository",
                &query.repositories,
                matrix
                    .results
                    .iter()
                    .map(|cell| &cell.repository)
                    .collect::<BTreeSet<_>>(),
            ),
            (
                "architecture",
                &query.arches,
                matrix
                    .results
                    .iter()
                    .map(|cell| &cell.arch)
                    .collect::<BTreeSet<_>>(),
            ),
        ] {
            for value in values {
                if !present.contains(value) {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected OBS build results response: no cell for requested {label} {value:?} in the {project:?} matrix"
                        ),
                    ));
                }
            }
        }
        let mut pending: Vec<ProjectHealthRow> = Vec::new();
        let mut seen_cells: BTreeSet<(String, String)> = BTreeSet::new();
        let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
        for cell in &matrix.results {
            if cell.project != project {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS build results response: cell for project {:?} in the {project:?} matrix",
                        cell.project
                    ),
                ));
            }
            if (!query.repositories.is_empty() && !query.repositories.contains(&cell.repository))
                || (!query.arches.is_empty() && !query.arches.contains(&cell.arch))
            {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS build results response: cell {:?}/{:?} outside the requested filter in the {project:?} matrix",
                        cell.repository, cell.arch
                    ),
                ));
            }
            if !seen_cells.insert((cell.repository.clone(), cell.arch.clone())) {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS build results response: duplicate cell {:?}/{:?} in the {project:?} matrix",
                        cell.repository, cell.arch
                    ),
                ));
            }
            for status in &cell.statuses {
                // A package twice in one cell is ambiguous whatever
                // the codes: broken+succeeded must not surface one
                // row and hide the other.
                let identity = (
                    status.package.clone(),
                    cell.repository.clone(),
                    cell.arch.clone(),
                );
                if !seen.insert(identity) {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected OBS build results response: duplicate status for {:?} in {:?}/{:?}",
                            status.package, cell.repository, cell.arch
                        ),
                    ));
                }
                if !HEALTH_CODES.contains(&status.code.as_str()) {
                    continue;
                }
                pending.push(ProjectHealthRow {
                    package: status.package.clone(),
                    repository: cell.repository.clone(),
                    arch: cell.arch.clone(),
                    code: status.code.clone(),
                    details: status.details.clone(),
                    cell_code: cell.code.clone(),
                    cell_dirty: cell.dirty,
                    last_job_code: None,
                    last_job_endtime: None,
                    last_job_age_secs: None,
                    source_rev: None,
                    source_time: None,
                    source_age_secs: None,
                });
            }
        }
        pending.sort_by(|a, b| {
            (&a.package, &a.repository, &a.arch).cmp(&(&b.package, &b.repository, &b.arch))
        });
        let total = pending.len();
        let mut rows: Vec<ProjectHealthRow> =
            pending.into_iter().skip(query.offset).take(limit).collect();
        let next_offset = if query.offset.saturating_add(rows.len()) < total {
            Some(query.offset + rows.len())
        } else {
            None
        };
        // Age inputs for the page only. Source reads deduplicate
        // per source package across cells and flavors.
        let mut source_cache: HashMap<String, (Option<u64>, Option<u64>)> = HashMap::new();
        for row in &mut rows {
            let jobs = self.job_history(
                project,
                &row.repository,
                &row.arch,
                Some(&row.package),
                Some(1),
                None,
            )?;
            if let Some(job) = jobs.first() {
                // An entry naming another cell fails closed. An
                // entry omitting repository/arch is accepted: that
                // is the server's normal shape for this per-cell
                // endpoint (live-proven), where the request path
                // already scopes repository and arch.
                if job.package != row.package
                    || job
                        .repository
                        .as_ref()
                        .is_some_and(|repo| repo != &row.repository)
                    || job.arch.as_ref().is_some_and(|arch| arch != &row.arch)
                {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected OBS job history response: entry for {:?} does not match health row {:?} in {:?}/{:?}",
                            job.package, row.package, row.repository, row.arch
                        ),
                    ));
                }
                row.last_job_code = Some(job.code.clone());
                row.last_job_endtime = known_timestamp(job.endtime);
                row.last_job_age_secs = age_secs(now_unix, job.endtime);
            }
            let base = source_package(&row.package).to_string();
            let (source_rev, source_time) = match source_cache.get(&base) {
                Some(cached) => *cached,
                None => {
                    let entries = self.package_log(project, &base, None, Some(1))?;
                    let latest = entries
                        .first()
                        .map(|entry| {
                            (
                                (entry.rev != 0).then_some(entry.rev),
                                known_timestamp(entry.time),
                            )
                        })
                        .unwrap_or((None, None));
                    source_cache.insert(base, latest);
                    latest
                }
            };
            row.source_rev = source_rev;
            row.source_time = source_time;
            row.source_age_secs = age_secs(now_unix, source_time);
        }
        Ok(ProjectHealth {
            project: project.to_string(),
            state: matrix.state,
            total,
            offset: query.offset,
            limit,
            next_offset,
            now_unix,
            rows,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    const NOW: u64 = 1_700_100_000;

    fn query() -> ProjectHealthQuery {
        ProjectHealthQuery {
            now_unix: Some(NOW),
            ..ProjectHealthQuery::default()
        }
    }

    /// Matrix with two unhealthy rows (one flavor), one healthy
    /// row and one failed row that must not surface. The matrix
    /// URLs pin `multibuild=1&locallink=1`: flavor expansion
    /// follows local links, so a locally linked package's flavors
    /// surface as their own rows.
    const MATRIX: &str = "<resultlist state=\"abc123\">\
        <result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\">\
        <status package=\"zeta\" code=\"unresolvable\"><details>nothing provides libnope</details></status>\
        <status package=\"alpha\" code=\"succeeded\"/>\
        <status package=\"mid\" code=\"failed\"/>\
        </result>\
        <result project=\"home:test\" repository=\"standard\" arch=\"aarch64\" code=\"broken\" state=\"broken\" dirty=\"true\">\
        <status package=\"beta:test\" code=\"broken\"/>\
        </result>\
        </resultlist>";

    fn health_http() -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                MATRIX,
            )
            .with_get(
                "https://api.opensuse.org/build/home:test/standard/x86_64/_jobhistory?package=zeta&limit=1",
                "<jobhistlist><jobhist repository=\"standard\" arch=\"x86_64\" package=\"zeta\" endtime=\"1700000000\" code=\"succeeded\"/></jobhistlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:test/standard/aarch64/_jobhistory?package=beta%3Atest&limit=1",
                "<jobhistlist/>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:test/zeta/_history?limit=1",
                "<revisionlist><revision rev=\"7\" vrev=\"1\"><time>1700050000</time></revision></revisionlist>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:test/beta/_history?limit=1",
                "<revisionlist><revision rev=\"3\" vrev=\"1\"><time>1700100000</time></revision></revisionlist>",
            )
    }

    #[test]
    fn project_health_reports_broken_and_unresolvable_with_ages() {
        let http = health_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let health = client.project_health("home:test", &query()).unwrap();
        assert_eq!(health.project, "home:test");
        assert_eq!(health.state.as_deref(), Some("abc123"));
        assert_eq!(health.total, 2);
        assert_eq!(health.next_offset, None);
        assert_eq!(health.now_unix, NOW);
        // Sorted by package: the flavor row first.
        let beta = &health.rows[0];
        assert_eq!(beta.package, "beta:test");
        assert_eq!(beta.code, "broken");
        assert_eq!(beta.cell_code, "broken");
        assert!(beta.cell_dirty);
        // No job ever ran: unknown, not zero.
        assert_eq!(beta.last_job_code, None);
        assert_eq!(beta.last_job_endtime, None);
        assert_eq!(beta.last_job_age_secs, None);
        // The flavor ages from the base package's source history.
        assert_eq!(beta.source_rev, Some(3));
        assert_eq!(beta.source_time, Some(NOW));
        assert_eq!(beta.source_age_secs, Some(0));
        let zeta = &health.rows[1];
        assert_eq!(zeta.package, "zeta");
        assert_eq!(zeta.code, "unresolvable");
        assert_eq!(zeta.details.as_deref(), Some("nothing provides libnope"));
        assert!(!zeta.cell_dirty);
        assert_eq!(zeta.last_job_code.as_deref(), Some("succeeded"));
        assert_eq!(zeta.last_job_endtime, Some(1_700_000_000));
        assert_eq!(zeta.last_job_age_secs, Some(100_000));
        assert_eq!(zeta.source_rev, Some(7));
        assert_eq!(zeta.source_age_secs, Some(50_000));
    }

    #[test]
    fn project_health_pages_without_reading_skipped_rows() {
        // Only the second row's age inputs are served: reading the
        // skipped first row would fail the whole read.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                MATRIX,
            )
            .with_get(
                "https://api.opensuse.org/build/home:test/standard/x86_64/_jobhistory?package=zeta&limit=1",
                "<jobhistlist/>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:test/zeta/_history?limit=1",
                "<revisionlist/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let health = client
            .project_health(
                "home:test",
                &ProjectHealthQuery {
                    limit: Some(1),
                    offset: 1,
                    ..query()
                },
            )
            .unwrap();
        assert_eq!(health.total, 2);
        assert_eq!(health.rows.len(), 1);
        assert_eq!(health.rows[0].package, "zeta");
        assert_eq!(health.next_offset, None);
        // Empty histories are unknown ages, not an error.
        assert_eq!(health.rows[0].source_rev, None);
        assert_eq!(health.rows[0].source_age_secs, None);
    }

    #[test]
    fn project_health_first_page_names_the_next_offset() {
        let http = health_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let health = client
            .project_health(
                "home:test",
                &ProjectHealthQuery {
                    limit: Some(1),
                    ..query()
                },
            )
            .unwrap();
        assert_eq!(health.rows.len(), 1);
        assert_eq!(health.next_offset, Some(1));
    }

    #[test]
    fn project_health_unread_age_input_fails_the_whole_read() {
        // The job history for zeta is not served: the read fails
        // instead of returning a page with a silently unknown age.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                MATRIX,
            )
            .with_get(
                "https://api.opensuse.org/build/home:test/standard/aarch64/_jobhistory?package=beta%3Atest&limit=1",
                "<jobhistlist/>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:test/beta/_history?limit=1",
                "<revisionlist/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.project_health("home:test", &query()).is_err());
    }

    #[test]
    fn project_health_foreign_cell_and_duplicate_row_fail_closed() {
        for matrix in [
            "<resultlist><result project=\"other\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"zeta\" code=\"broken\"/></result></resultlist>",
            "<resultlist><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"zeta\" code=\"broken\"/><status package=\"zeta\" code=\"unresolvable\"/></result></resultlist>",
        ] {
            let http = FakeHttp::new().with_get(
                "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                matrix,
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert!(
                client.project_health("home:test", &query()).is_err(),
                "{matrix}"
            );
        }
    }

    #[test]
    fn project_health_mismatched_job_entry_fails_closed() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                MATRIX,
            )
            .with_get(
                "https://api.opensuse.org/build/home:test/standard/aarch64/_jobhistory?package=beta%3Atest&limit=1",
                "<jobhistlist><jobhist package=\"someone-else\" endtime=\"1700000000\" code=\"failed\"/></jobhistlist>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.project_health("home:test", &query()).is_err());
    }

    #[test]
    fn project_health_future_timestamp_has_no_age() {
        assert_eq!(age_secs(NOW, Some(NOW + 60)), None);
        assert_eq!(age_secs(NOW, Some(NOW)), Some(0));
        assert_eq!(age_secs(NOW, None), None);
    }

    #[test]
    fn project_health_rejects_invalid_input_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.project_health("bad/project", &query()).is_err());
        for limit in [0, MAX_LIMIT + 1] {
            assert!(
                client
                    .project_health(
                        "home:test",
                        &ProjectHealthQuery {
                            limit: Some(limit),
                            ..query()
                        },
                    )
                    .is_err(),
                "limit {limit}"
            );
        }
        assert!(
            client
                .project_health(
                    "home:test",
                    &ProjectHealthQuery {
                        repositories: vec!["bad repo".to_string()],
                        ..query()
                    },
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn project_health_typo_filter_fails_closed_not_healthy() {
        // A requested repository/arch with no cell in the matrix is
        // unread scope: an empty resultlist for a typo must not
        // read as total 0, healthy. One typo among valid filters,
        // and a repository/arch combination with no cell, fail too.
        let standard_cell = "<resultlist><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"alpha\" code=\"succeeded\"/></result></resultlist>";
        for (repositories, arches, url, matrix) in [
            (
                vec!["typo-repo"],
                vec![],
                "https://api.opensuse.org/build/home:test/_result?repository=typo-repo&multibuild=1&locallink=1",
                "<resultlist/>",
            ),
            (
                vec![],
                vec!["x86_65"],
                "https://api.opensuse.org/build/home:test/_result?arch=x86_65&multibuild=1&locallink=1",
                "<resultlist/>",
            ),
            (
                vec!["standard", "typo-repo"],
                vec![],
                "https://api.opensuse.org/build/home:test/_result?repository=standard&repository=typo-repo&multibuild=1&locallink=1",
                standard_cell,
            ),
            (
                vec!["standard"],
                vec!["aarch64"],
                "https://api.opensuse.org/build/home:test/_result?repository=standard&arch=aarch64&multibuild=1&locallink=1",
                "<resultlist/>",
            ),
        ] {
            let http = FakeHttp::new().with_get(url, matrix);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert!(
                client
                    .project_health(
                        "home:test",
                        &ProjectHealthQuery {
                            repositories: repositories.iter().map(|v| v.to_string()).collect(),
                            arches: arches.iter().map(|v| v.to_string()).collect(),
                            ..query()
                        },
                    )
                    .is_err(),
                "{url} {matrix}"
            );
        }
        // A filter whose cell is present and healthy is a true
        // empty report, and a cell outside the requested filter
        // fails closed instead of widening the scope.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/home:test/_result?repository=standard&arch=x86_64&multibuild=1&locallink=1",
            standard_cell,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let health = client
            .project_health(
                "home:test",
                &ProjectHealthQuery {
                    repositories: vec!["standard".to_string()],
                    arches: vec!["x86_64".to_string()],
                    ..query()
                },
            )
            .unwrap();
        assert_eq!(health.total, 0);
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/home:test/_result?repository=standard&multibuild=1&locallink=1",
            "<resultlist><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"alpha\" code=\"succeeded\"/></result><result project=\"home:test\" repository=\"other\" arch=\"x86_64\" code=\"published\"><status package=\"zeta\" code=\"broken\"/></result></resultlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .project_health(
                    "home:test",
                    &ProjectHealthQuery {
                        repositories: vec!["standard".to_string()],
                        ..query()
                    },
                )
                .is_err()
        );
    }

    #[test]
    fn project_health_duplicate_status_or_cell_fails_closed() {
        // The same package twice in one cell is ambiguous whatever
        // the codes: broken+succeeded must not surface one row and
        // hide the other. A repeated repository/arch cell is
        // ambiguous even with disjoint packages.
        for matrix in [
            "<resultlist><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"zeta\" code=\"broken\"/><status package=\"zeta\" code=\"succeeded\"/></result></resultlist>",
            "<resultlist><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"zeta\" code=\"succeeded\"/><status package=\"zeta\" code=\"broken\"/></result></resultlist>",
            "<resultlist><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"zeta\" code=\"broken\"/></result><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"alpha\" code=\"succeeded\"/></result></resultlist>",
        ] {
            // Age inputs are served: a read that accepts the
            // duplicate shape succeeds, so only the duplicate
            // check itself can fail this.
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                    matrix,
                )
                .with_get(
                    "https://api.opensuse.org/build/home:test/standard/x86_64/_jobhistory?package=zeta&limit=1",
                    "<jobhistlist/>",
                )
                .with_get(
                    "https://api.opensuse.org/source/home:test/zeta/_history?limit=1",
                    "<revisionlist/>",
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert!(
                client.project_health("home:test", &query()).is_err(),
                "{matrix}"
            );
        }
    }

    #[test]
    fn project_health_job_entry_omitting_cell_is_path_scoped_mismatch_fails() {
        // The per-cell job-history endpoint's normal entry omits
        // repository/arch (the request path scopes them; live
        // shape), so omission is accepted and pinned. An entry
        // that does name a repository/arch must name this row's
        // cell: another cell fails closed.
        let matrix = "<resultlist><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"zeta\" code=\"broken\"/></result></resultlist>";
        for job in [
            "<jobhistlist><jobhist package=\"zeta\" endtime=\"1700000000\" code=\"failed\"/></jobhistlist>",
            "<jobhistlist><jobhist repository=\"standard\" package=\"zeta\" endtime=\"1700000000\" code=\"failed\"/></jobhistlist>",
            "<jobhistlist><jobhist arch=\"x86_64\" package=\"zeta\" endtime=\"1700000000\" code=\"failed\"/></jobhistlist>",
        ] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                    matrix,
                )
                .with_get(
                    "https://api.opensuse.org/build/home:test/standard/x86_64/_jobhistory?package=zeta&limit=1",
                    job,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:test/zeta/_history?limit=1",
                    "<revisionlist/>",
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let health = client.project_health("home:test", &query()).unwrap();
            assert_eq!(
                health.rows[0].last_job_code.as_deref(),
                Some("failed"),
                "{job}"
            );
        }
        for job in [
            "<jobhistlist><jobhist repository=\"other\" arch=\"x86_64\" package=\"zeta\" endtime=\"1700000000\" code=\"failed\"/></jobhistlist>",
            "<jobhistlist><jobhist repository=\"standard\" arch=\"aarch64\" package=\"zeta\" endtime=\"1700000000\" code=\"failed\"/></jobhistlist>",
        ] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                    matrix,
                )
                .with_get(
                    "https://api.opensuse.org/build/home:test/standard/x86_64/_jobhistory?package=zeta&limit=1",
                    job,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:test/zeta/_history?limit=1",
                    "<revisionlist/>",
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert!(
                client.project_health("home:test", &query()).is_err(),
                "{job}"
            );
        }
    }

    #[test]
    fn project_health_zero_timestamps_and_rev_are_unknown_not_epoch() {
        // Zero is the server's no-value shape, not 1970: a zero
        // endtime/source-time has no age and a zero rev is no rev.
        assert_eq!(age_secs(NOW, Some(0)), None);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
                "<resultlist><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"zeta\" code=\"broken\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:test/standard/x86_64/_jobhistory?package=zeta&limit=1",
                "<jobhistlist><jobhist repository=\"standard\" arch=\"x86_64\" package=\"zeta\" endtime=\"0\" code=\"failed\"/></jobhistlist>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:test/zeta/_history?limit=1",
                "<revisionlist><revision rev=\"0\" vrev=\"0\"><time>0</time></revision></revisionlist>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let health = client.project_health("home:test", &query()).unwrap();
        let row = &health.rows[0];
        assert_eq!(row.last_job_code.as_deref(), Some("failed"));
        assert_eq!(row.last_job_endtime, None);
        assert_eq!(row.last_job_age_secs, None);
        assert_eq!(row.source_rev, None);
        assert_eq!(row.source_time, None);
        assert_eq!(row.source_age_secs, None);
    }

    #[test]
    fn project_health_healthy_project_is_an_empty_report() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/home:test/_result?multibuild=1&locallink=1",
            "<resultlist state=\"abc\"><result project=\"home:test\" repository=\"standard\" arch=\"x86_64\" code=\"published\"><status package=\"alpha\" code=\"succeeded\"/></result></resultlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let health = client.project_health("home:test", &query()).unwrap();
        assert_eq!(health.total, 0);
        assert!(health.rows.is_empty());
        assert_eq!(health.next_offset, None);
    }
}
