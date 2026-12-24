//! The fetching half of upstream releases: `list_releases`
//! over the shared HTTP client, constructing the validator
//! crate's `UpstreamReleases`. The types and `detect_source`
//! live in the crate; this adapter stays in geectl.

use crate::error::ErrorKind;
use crate::http::HttpClient;
use crate::version::is_prerelease;
use opensuse_source_validator::changelog::upstream::{
    Release, UpstreamKind, UpstreamSource, in_scheme, is_numeric_version, normalize_date, release,
    tag_version,
};

/// The paged lists cap at 100 entries a page, ten pages of releases
/// and twenty of tags: a list longer than the cap is not returned
/// cut short, since a release beyond it could be the one the range
/// needs.
const RELEASE_PAGES: usize = 10;
const TAG_PAGES: usize = 20;
const PAGE_SIZE: usize = 100;

/// The `User-Agent` the upstream fetch sends, and the `Accept` it
/// asks for: crates.io 403s a request with no identifying
/// User-Agent, and the shared client's default is the JSON APIs'
/// `Accept: application/xml`, which the registries ignore today but
/// a self-hosted GitLab need not.
const UPSTREAM_USER_AGENT: &str = concat!(
    "geectl/",
    env!("CARGO_PKG_VERSION"),
    " (https://github.com/geckonia/geectl)"
);
const UPSTREAM_ACCEPT: &str = "application/json";

/// The most JSON requests one `list_releases` call may issue: the
/// GitHub arm pages releases (10) then tags (20); the GitLab arm
/// pages tags (20); every other arm issues one. The page caps
/// already bound it, but the number is explicit here so a cap
/// change cannot silently raise it. It counts logical requests:
/// each may still retry inside the shared client (up to
/// `RETRY_POLICY.max_retries` retries on a transient status), so
/// the attempt budget is four times this.
const RELEASE_REQUEST_BUDGET: usize = RELEASE_PAGES + TAG_PAGES;

/// The requests one `list_releases` call has left.
struct RequestBudget {
    limit: usize,
    remaining: std::cell::Cell<usize>,
}

impl RequestBudget {
    fn new(limit: usize) -> Self {
        RequestBudget {
            limit,
            remaining: std::cell::Cell::new(limit),
        }
    }

    fn take(&self) -> Result<(), String> {
        let left = self.remaining.get();
        if left == 0 {
            return Err(format!(
                "upstream fetch exceeded its request budget of {} requests",
                self.limit
            ));
        }
        self.remaining.set(left - 1);
        Ok(())
    }
}

/// Every page `fetch(page)` returns, 100 entries per page;
/// `None` when page 1 is a 404. A list longer than the cap is not
/// returned cut short: a release beyond it could be the one the
/// range needs. A page that is not a list is a malformed answer,
/// not an empty one.
fn paged_json(
    mut fetch: impl FnMut(usize) -> Result<Option<serde_json::Value>, String>,
    cap: usize,
) -> Result<Option<Vec<serde_json::Value>>, String> {
    let mut out = Vec::new();
    for page in 1..=cap {
        match fetch(page)? {
            None => return Ok(if page == 1 { None } else { Some(out) }),
            Some(value) => {
                let Some(items) = value.as_array() else {
                    return Err(format!(
                        "page {page} is not a list: the upstream answer is malformed"
                    ));
                };
                let last = items.len() < PAGE_SIZE;
                out.extend(items.iter().cloned());
                if last {
                    return Ok(Some(out));
                }
            }
        }
    }
    Err(format!(
        "more than {} entries: the list would be incomplete",
        cap * PAGE_SIZE
    ))
}

fn parse_json(body: &str, what: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(body).map_err(|err| format!("{what} returned unparsable JSON: {err}"))
}

fn get_json(
    client: &dyn HttpClient,
    url: &str,
    budget: &RequestBudget,
) -> Result<Option<serde_json::Value>, String> {
    budget.take()?;
    match client.get_with_headers(
        url,
        &[
            ("User-Agent", UPSTREAM_USER_AGENT),
            ("Accept", UPSTREAM_ACCEPT),
        ],
    ) {
        Ok(body) => Ok(Some(parse_json(&body, url)?)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.to_string()),
    }
}

fn parse_date(value: &serde_json::Value) -> Option<String> {
    value.as_str().and_then(normalize_date)
}

/// GitHub releases plus the version tags that have no release
/// object. Drafts and tags outside the scheme are dropped; a
/// release GitHub flags as a pre-release keeps its flag.
fn parse_github(
    releases: &[serde_json::Value],
    tags: &[serde_json::Value],
    prefix: Option<&str>,
) -> Vec<Release> {
    let mut out = Vec::new();
    let mut objects = std::collections::HashSet::new();
    {
        for rel in releases {
            let tag = rel
                .get("tag_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !tag.is_empty() {
                objects.insert(tag.clone());
            }
            if rel.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            if !in_scheme(&tag, prefix) {
                continue;
            }
            let version = tag_version(&tag, prefix);
            if !is_numeric_version(version) {
                continue;
            }
            out.push(release(
                version,
                &tag,
                parse_date(rel.get("published_at").unwrap_or(&serde_json::Value::Null)),
                rel.get("prerelease")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                true,
            ));
        }
    }
    {
        for item in tags {
            let tag = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if tag.is_empty() || objects.contains(&tag) || !in_scheme(&tag, prefix) {
                continue;
            }
            let version = tag_version(&tag, prefix);
            if is_numeric_version(version) {
                out.push(release(version, &tag, None, false, false));
            }
        }
    }
    out
}

/// GitLab tags.
fn parse_gitlab(tags: &[serde_json::Value], prefix: Option<&str>) -> Vec<Release> {
    let mut out = Vec::new();
    {
        for item in tags {
            let tag = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !in_scheme(&tag, prefix) {
                continue;
            }
            let version = tag_version(&tag, prefix);
            if !is_numeric_version(version) {
                continue;
            }
            let date = item
                .get("commit")
                .and_then(|c| c.get("committed_date"))
                .and_then(parse_date);
            out.push(release(version, &tag, date, false, true));
        }
    }
    out
}

/// PyPI releases: yanked files and pre-releases are dropped; the
/// date is the newest live file's upload.
fn parse_pypi(doc: &serde_json::Value) -> Vec<Release> {
    let mut out = Vec::new();
    if let Some(releases) = doc.get("releases").and_then(|v| v.as_object()) {
        for (version, files) in releases {
            let Some(files) = files.as_array() else {
                continue;
            };
            let live: Vec<&serde_json::Value> = files
                .iter()
                .filter(|f| !f.get("yanked").and_then(|v| v.as_bool()).unwrap_or(false))
                .collect();
            if live.is_empty() || is_prerelease(version) {
                continue;
            }
            let date = live
                .iter()
                .filter_map(|f| f.get("upload_time_iso_8601").and_then(parse_date))
                .max();
            out.push(release(version, version, date, false, true));
        }
    }
    out
}

/// npm versions: anything after `-` is a pre-release
/// (`15.0.0-canary.1`, `-next.0`).
fn parse_npm_doc(doc: &serde_json::Value) -> Vec<Release> {
    let mut out = Vec::new();
    let times = doc.get("time").and_then(|v| v.as_object());
    if let Some(versions) = doc.get("versions").and_then(|v| v.as_object()) {
        for version in versions.keys() {
            if version.contains('-') || is_prerelease(version) {
                continue;
            }
            let date = times.and_then(|t| t.get(version)).and_then(parse_date);
            out.push(release(version, version, date, false, true));
        }
    }
    out
}

/// crates.io versions: yanked and pre-release versions are dropped.
fn parse_crates(doc: &serde_json::Value) -> Vec<Release> {
    let mut out = Vec::new();
    if let Some(versions) = doc.get("versions").and_then(|v| v.as_array()) {
        for item in versions {
            let Some(num) = item.get("num").and_then(|v| v.as_str()) else {
                continue;
            };
            if num.contains('-')
                || item
                    .get("yanked")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                || is_prerelease(num)
            {
                continue;
            }
            let date = item.get("created_at").and_then(parse_date);
            out.push(release(num, num, date, false, true));
        }
    }
    out
}

/// Percent-encode a URL path segment, keeping the unreserved set
/// and `@` (npm scoped names) unencoded.
fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'@') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Every release of one source. `Err` is the reason the source did
/// not answer (transport, rate limit, malformed body) or a fact
/// about it (no such repository); the caller reports it as a skip,
/// never as a clean pass.
pub fn list_releases(
    client: &dyn HttpClient,
    source: &UpstreamSource,
) -> Result<Vec<Release>, String> {
    list_releases_budgeted(client, source, RequestBudget::new(RELEASE_REQUEST_BUDGET))
}

fn list_releases_budgeted(
    client: &dyn HttpClient,
    source: &UpstreamSource,
    budget: RequestBudget,
) -> Result<Vec<Release>, String> {
    match source.kind {
        UpstreamKind::GitHub => {
            let owner = source.host.as_deref().unwrap_or("");
            let base = format!("https://api.github.com/repos/{owner}/{}", source.name);
            let releases = paged_json(
                |page| {
                    get_json(
                        client,
                        &format!("{base}/releases?per_page=100&page={page}"),
                        &budget,
                    )
                },
                RELEASE_PAGES,
            )?
            .ok_or_else(|| format!("github {owner}/{}: no such repository", source.name))?;
            let tags = paged_json(
                |page| {
                    get_json(
                        client,
                        &format!("{base}/tags?per_page=100&page={page}"),
                        &budget,
                    )
                },
                TAG_PAGES,
            )?
            .unwrap_or_default();
            Ok(parse_github(&releases, &tags, source.tag_prefix.as_deref()))
        }
        UpstreamKind::GitLab => {
            let host = source.host.as_deref().unwrap_or("");
            // The project path keeps its slashes encoded, like the
            // script's `quote(proj, safe="")`.
            let encoded = source
                .name
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect::<String>();
            let url =
                format!("https://{host}/api/v4/projects/{encoded}/repository/tags?per_page=100");
            let tags = paged_json(
                |page| get_json(client, &format!("{url}&page={page}"), &budget),
                TAG_PAGES,
            )?
            .ok_or_else(|| format!("gitlab {}: no such project", source.name))?;
            Ok(parse_gitlab(&tags, source.tag_prefix.as_deref()))
        }
        UpstreamKind::PyPI => {
            let doc = get_json(
                client,
                &format!("https://pypi.org/pypi/{}/json", source.name),
                &budget,
            )?
            .ok_or_else(|| format!("pypi {}: no such project", source.name))?;
            Ok(parse_pypi(&doc))
        }
        UpstreamKind::Npm => {
            // Scoped names keep the slash encoded (`@scope%2Fname`),
            // like the script's `quote(name, safe='@')`.
            let doc = get_json(
                client,
                &format!(
                    "https://registry.npmjs.org/{}",
                    encode_segment(&source.name)
                ),
                &budget,
            )?
            .ok_or_else(|| format!("npm {}: no such package", source.name))?;
            Ok(parse_npm_doc(&doc))
        }
        UpstreamKind::Crates => {
            let doc = get_json(
                client,
                &format!(
                    "https://crates.io/api/v1/crates/{}",
                    encode_segment(&source.name)
                ),
                &budget,
            )?
            .ok_or_else(|| format!("crates.io {}: no such crate", source.name))?;
            Ok(parse_crates(&doc))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::FakeHttp;

    fn source(kind: UpstreamKind, host: Option<&str>, name: &str) -> UpstreamSource {
        UpstreamSource {
            kind,
            host: host.map(str::to_string),
            name: name.to_string(),
            tag_prefix: None,
        }
    }

    #[test]
    fn github_parse_drops_drafts_and_bare_tags_keep_no_object() {
        let releases = serde_json::json!([
            {"tag_name": "v1.2.0", "published_at": "2026-01-02T03:04:05Z", "prerelease": false, "draft": false},
            {"tag_name": "v1.3.0", "published_at": "2026-02-02T03:04:05Z", "prerelease": true, "draft": false},
            {"tag_name": "v1.4.0", "published_at": "2026-03-02T03:04:05Z", "prerelease": false, "draft": true},
            {"tag_name": "other-2.0", "published_at": "2026-03-02T03:04:05Z", "prerelease": false, "draft": false}
        ]);
        let tags = serde_json::json!([
            {"name": "v1.1.0"},
            {"name": "v1.2.0"},
            {"name": "v1.2.0rc1"}
        ]);
        let out = parse_github(
            releases.as_array().unwrap(),
            tags.as_array().unwrap(),
            Some("v"),
        );
        assert_eq!(out.len(), 3);
        assert!(out.iter().any(|r| r.version == "1.1.0" && !r.object));
        assert!(out.iter().any(|r| r.version == "1.2.0" && r.object));
        assert!(out.iter().any(|r| r.version == "1.3.0" && r.flagged));
        assert_eq!(out[0].date.as_deref(), Some("2026-01-02T03:04:05+00:00"));
    }

    #[test]
    fn gitlab_parse_reads_commit_dates() {
        let tags = serde_json::json!([
            {"name": "v1.2.0", "commit": {"committed_date": "2026-01-02T03:04:05.000+00:00"}},
            {"name": "nightly-1", "commit": {"committed_date": "2026-01-03T03:04:05.000+00:00"}}
        ]);
        let out = parse_gitlab(tags.as_array().unwrap(), Some("v"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].version, "1.2.0");
        assert_eq!(out[0].date.as_deref(), Some("2026-01-02T03:04:05+00:00"));
    }

    #[test]
    fn pypi_parse_drops_yanked_and_prereleases() {
        let doc = serde_json::json!({
            "releases": {
                "1.1": [{"yanked": false, "upload_time_iso_8601": "2026-01-01T00:00:00+00:00"}],
                "1.2": [{"yanked": true, "upload_time_iso_8601": "2026-01-02T00:00:00+00:00"}],
                "1.3rc1": [{"yanked": false, "upload_time_iso_8601": "2026-01-03T00:00:00+00:00"}],
                "1.4": [
                    {"yanked": false, "upload_time_iso_8601": "2026-01-04T00:00:00+00:00"},
                    {"yanked": false, "upload_time_iso_8601": "2026-01-05T00:00:00+00:00"}
                ]
            }
        });
        let out = parse_pypi(&doc);
        assert_eq!(out.len(), 2);
        let v14 = out.iter().find(|r| r.version == "1.4").expect("1.4");
        assert_eq!(v14.date.as_deref(), Some("2026-01-05T00:00:00+00:00"));
    }

    #[test]
    fn npm_and_crates_parse_drop_prereleases() {
        let doc = serde_json::json!({
            "versions": {"1.1": {}, "15.0.0-canary.1": {}, "1.2": {}},
            "time": {"1.1": "2026-01-01T00:00:00.000Z", "1.2": "2026-01-02T00:00:00.000Z"}
        });
        let out = parse_npm_doc(&doc);
        assert_eq!(out.len(), 2);
        let doc = serde_json::json!({
            "versions": [
                {"num": "1.1", "yanked": false, "created_at": "2026-01-01T00:00:00.000000Z"},
                {"num": "1.2.0-beta.1", "yanked": false, "created_at": "2026-01-02T00:00:00.000000Z"},
                {"num": "1.3", "yanked": true, "created_at": "2026-01-03T00:00:00.000000Z"}
            ]
        });
        let out = parse_crates(&doc);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].version, "1.1");
    }

    #[test]
    fn paged_stops_at_a_short_page_and_errors_past_the_cap() {
        let full = serde_json::Value::Array((0..100).map(serde_json::Value::from).collect());
        let out = paged_json(
            |page| {
                Ok(if page == 1 {
                    Some(full.clone())
                } else {
                    Some(serde_json::json!([1]))
                })
            },
            10,
        )
        .expect("pages")
        .expect("some");
        assert_eq!(out.len(), 101);
        let err = paged_json(|_| Ok(Some(full.clone())), 2).expect_err("over the cap");
        assert!(err.contains("more than 200 entries"), "{err}");
        let none = paged_json(|_| Ok::<Option<serde_json::Value>, String>(None), 10)
            .expect("none")
            .is_none();
        assert!(none);
    }

    #[test]
    fn list_releases_github_reads_releases_then_tags() {
        let client = FakeHttp::new()
            .with_get(
                "https://api.github.com/repos/someone/thing/releases?per_page=100&page=1",
                r#"[{"tag_name": "v1.2.0", "published_at": "2026-01-02T03:04:05Z", "prerelease": false, "draft": false}]"#,
            )
            .with_get(
                "https://api.github.com/repos/someone/thing/tags?per_page=100&page=1",
                r#"[{"name": "v1.1.0"}, {"name": "v1.2.0"}]"#,
            );
        let out = list_releases(
            &client,
            &source(UpstreamKind::GitHub, Some("someone"), "thing"),
        )
        .expect("releases");
        assert_eq!(out.len(), 2);
        assert!(out.iter().any(|r| r.version == "1.1.0" && !r.object));
    }

    #[test]
    fn list_releases_reports_a_missing_repo_and_a_dead_source() {
        let client =
            FakeHttp::new().with_get_error("https://pypi.org/pypi/nope/json", ErrorKind::NotFound);
        let err = list_releases(&client, &source(UpstreamKind::PyPI, None, "nope"))
            .expect_err("no such project");
        assert!(err.contains("no such project"), "{err}");

        let client = FakeHttp::new()
            .with_get_error("https://pypi.org/pypi/thing/json", ErrorKind::NetworkError);
        let err = list_releases(&client, &source(UpstreamKind::PyPI, None, "thing"))
            .expect_err("dead source");
        assert!(err.contains("canned GET error"), "{err}");
    }

    #[test]
    fn list_releases_sends_an_identifying_user_agent_and_json_accept() {
        // The crates arm is the one that 403s without an
        // identifying User-Agent; every JSON fetch carries the same
        // headers.
        let client = FakeHttp::new().with_get(
            "https://crates.io/api/v1/crates/serde",
            r#"{"versions": [{"num": "1.1", "yanked": false, "created_at": "2026-01-01T00:00:00.000000Z"}]}"#,
        );
        let out =
            list_releases(&client, &source(UpstreamKind::Crates, None, "serde")).expect("releases");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].version, "1.1");
        let calls = client.get_with_headers_calls();
        assert_eq!(calls.len(), 1, "calls: {calls:?}");
        assert_eq!(calls[0].0, "https://crates.io/api/v1/crates/serde");
        let headers = &calls[0].1;
        let agent = headers
            .iter()
            .find(|(name, _)| name == "User-Agent")
            .map(|(_, value)| value.as_str());
        assert!(
            agent.is_some_and(|value| value.starts_with("geectl/")),
            "headers: {headers:?}"
        );
        assert!(
            headers
                .iter()
                .any(|(name, value)| name == "Accept" && value == "application/json"),
            "headers: {headers:?}"
        );
    }

    #[test]
    fn request_budget_counts_requests_and_names_the_cap() {
        let budget = RequestBudget::new(1);
        assert!(budget.take().is_ok());
        let err = budget.take().expect_err("second take");
        assert!(err.contains("request budget of 1 requests"), "{err}");
    }

    #[test]
    fn list_releases_with_no_budget_left_fetches_nothing() {
        let client = FakeHttp::new().with_get("https://pypi.org/pypi/thing/json", "{}");
        let err = list_releases_budgeted(
            &client,
            &source(UpstreamKind::PyPI, None, "thing"),
            RequestBudget::new(0),
        )
        .expect_err("no budget");
        assert!(err.contains("request budget"), "{err}");
        assert!(client.get_with_headers_calls().is_empty());
    }
}
