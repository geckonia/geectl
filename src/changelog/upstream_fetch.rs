//! The fetching half of upstream releases: `list_releases`
//! over the shared HTTP client, constructing the validator
//! crate's `UpstreamReleases`. The types and `detect_source`
//! live in the crate; this adapter stays in geectl.

use crate::debug::flatten_one_line;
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
/// GitHub arm pages releases (10) then tags (20), each with one
/// proof page past the cap; the GitLab arm pages tags (20) plus
/// its proof page; every other arm issues one. The page caps
/// already bound it, but the number is explicit here so a cap
/// change cannot silently raise it. It counts logical requests:
/// each may still retry inside the shared client (up to
/// `RETRY_POLICY.max_retries` retries on a transient status), so
/// the attempt budget is four times this.
const RELEASE_REQUEST_BUDGET: usize = RELEASE_PAGES + 1 + TAG_PAGES + 1;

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
/// `None` when page 1 is a 404. A 404 past page 1 is an error,
/// never a silent truncation of the pages already read. A list
/// longer than the cap is not returned cut short: a release
/// beyond it could be the one the range needs. Exactly at the
/// cap, one proof page past it decides: an empty proof page
/// returns the list, anything on it fails. A page that is not a
/// list, or holds more than a page, is a malformed answer, not
/// an empty one.
fn paged_json(
    mut fetch: impl FnMut(usize) -> Result<Option<serde_json::Value>, String>,
    cap: usize,
) -> Result<Option<Vec<serde_json::Value>>, String> {
    let mut out = Vec::new();
    for page in 1..=cap {
        match fetch(page)? {
            None if page == 1 => return Ok(None),
            None => {
                return Err(format!(
                    "page {page} returned 404 after {} entries: the list would be incomplete",
                    out.len()
                ));
            }
            Some(value) => {
                let Some(items) = value.as_array() else {
                    return Err(format!(
                        "page {page} is not a list: the upstream answer is malformed"
                    ));
                };
                if items.len() > PAGE_SIZE {
                    return Err(format!(
                        "page {page} holds {} entries, more than the {PAGE_SIZE} asked for: the upstream answer is malformed",
                        items.len()
                    ));
                }
                let last = items.len() < PAGE_SIZE;
                out.extend(items.iter().cloned());
                if last {
                    return Ok(Some(out));
                }
            }
        }
    }
    // Exactly `cap` full pages: one more read proves the bound,
    // like the Gitea client's `read_paged`. An empty proof page
    // means exactly at the cap and is returned; anything on it,
    // or a 404 where the empty page belongs, fails.
    match fetch(cap + 1)? {
        None => Err(format!(
            "page {} returned 404 after {} entries: the list would be incomplete",
            cap + 1,
            out.len()
        )),
        Some(value) => {
            let Some(items) = value.as_array() else {
                return Err(format!(
                    "page {} is not a list: the upstream answer is malformed",
                    cap + 1
                ));
            };
            if items.is_empty() {
                Ok(Some(out))
            } else {
                Err(format!(
                    "more than {} entries: the list would be incomplete",
                    cap * PAGE_SIZE
                ))
            }
        }
    }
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

/// A flag field (`draft`, `prerelease`, `yanked`): absent reads
/// as false, but present and not a bool is a malformed answer —
/// a shape-broken draft or yanked entry must not read as live.
fn flag_field(entry: &serde_json::Value, field: &str, what: &str) -> Result<bool, String> {
    match entry.get(field) {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or_else(|| {
            format!("{what} {field} is not a bool: the upstream answer is malformed")
        }),
    }
}

/// A date field: absent or null is dateless, a string is
/// normalized (an unrecognized format stays dateless), and any
/// other type is a malformed answer.
fn date_field(value: Option<&serde_json::Value>, what: &str) -> Result<Option<String>, String> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value.as_str().map(normalize_date).ok_or_else(|| {
            format!("{what} date is not a string: the upstream answer is malformed")
        }),
    }
}

/// An identity field (`tag_name`, `name`, `num`, a version key):
/// empty or blank is a malformed answer, never a silently
/// dropped or empty-version release.
fn identity(value: &str, what: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{what} is empty: the upstream answer is malformed"));
    }
    Ok(())
}

/// GitHub releases plus the version tags that have no release
/// object. Drafts and tags outside the scheme are dropped; a
/// release GitHub flags as a pre-release keeps its flag. An
/// entry without its tag name is a malformed answer, never a
/// silently shortened list; an empty identity, a non-bool
/// draft/prerelease flag, or a wrong-type date is malformed
/// too, never a silently included or dropped release.
fn parse_github(
    releases: &[serde_json::Value],
    tags: &[serde_json::Value],
    prefix: Option<&str>,
) -> Result<Vec<Release>, String> {
    let mut out = Vec::new();
    let mut objects = std::collections::HashSet::new();
    {
        for rel in releases {
            let Some(tag) = rel.get("tag_name").and_then(|v| v.as_str()) else {
                return Err(
                    "github release entry has no tag_name: the upstream answer is malformed"
                        .to_string(),
                );
            };
            identity(tag, "github release tag_name")?;
            let tag = tag.to_string();
            objects.insert(tag.clone());
            let draft = flag_field(rel, "draft", "github release")?;
            let prerelease = flag_field(rel, "prerelease", "github release")?;
            let date = date_field(rel.get("published_at"), "github release published_at")?;
            if draft {
                continue;
            }
            if !in_scheme(&tag, prefix) {
                continue;
            }
            let version = tag_version(&tag, prefix);
            if !is_numeric_version(version) {
                continue;
            }
            out.push(release(version, &tag, date, prerelease, true));
        }
    }
    {
        for item in tags {
            let Some(tag) = item.get("name").and_then(|v| v.as_str()) else {
                return Err(
                    "github tag entry has no name: the upstream answer is malformed".to_string(),
                );
            };
            identity(tag, "github tag name")?;
            let tag = tag.to_string();
            if objects.contains(&tag) || !in_scheme(&tag, prefix) {
                continue;
            }
            let version = tag_version(&tag, prefix);
            if is_numeric_version(version) {
                out.push(release(version, &tag, None, false, false));
            }
        }
    }
    Ok(out)
}

/// GitLab tags. An entry without its name is a malformed
/// answer, never a silently shortened list; an empty name, a
/// non-object commit, or a wrong-type date is malformed too.
fn parse_gitlab(tags: &[serde_json::Value], prefix: Option<&str>) -> Result<Vec<Release>, String> {
    let mut out = Vec::new();
    {
        for item in tags {
            let Some(tag) = item.get("name").and_then(|v| v.as_str()) else {
                return Err(
                    "gitlab tag entry has no name: the upstream answer is malformed".to_string(),
                );
            };
            identity(tag, "gitlab tag name")?;
            let tag = tag.to_string();
            let date = match item.get("commit") {
                None | Some(serde_json::Value::Null) => None,
                Some(commit) if commit.is_object() => {
                    date_field(commit.get("committed_date"), "gitlab tag committed_date")?
                }
                Some(_) => {
                    return Err(
                        "gitlab tag commit is not an object: the upstream answer is malformed"
                            .to_string(),
                    );
                }
            };
            if !in_scheme(&tag, prefix) {
                continue;
            }
            let version = tag_version(&tag, prefix);
            if !is_numeric_version(version) {
                continue;
            }
            out.push(release(version, &tag, date, false, true));
        }
    }
    Ok(out)
}

/// PyPI releases: yanked files and pre-releases are dropped; the
/// date is the newest live file's upload. A document without the
/// `releases` object, or a version whose files are not a list, is
/// a malformed answer, never an empty release list; an empty
/// version, a non-object file, a non-bool yanked flag, or a
/// wrong-type upload date is malformed too.
fn parse_pypi(doc: &serde_json::Value) -> Result<Vec<Release>, String> {
    let mut out = Vec::new();
    let Some(releases) = doc.get("releases").and_then(|v| v.as_object()) else {
        return Err(
            "pypi document has no releases object: the upstream answer is malformed".to_string(),
        );
    };
    {
        for (version, files) in releases {
            identity(version, "pypi version")?;
            let Some(files) = files.as_array() else {
                return Err(format!(
                    "pypi releases for {} are not a list: the upstream answer is malformed",
                    flatten_one_line(version)
                ));
            };
            let mut live_dates = Vec::new();
            let mut live = 0;
            for file in files {
                if !file.is_object() {
                    return Err(format!(
                        "pypi file entry for {} is not an object: the upstream answer is malformed",
                        flatten_one_line(version)
                    ));
                }
                let yanked = flag_field(file, "yanked", "pypi file")?;
                let date = date_field(
                    file.get("upload_time_iso_8601"),
                    "pypi file upload_time_iso_8601",
                )?;
                if !yanked {
                    live += 1;
                    live_dates.extend(date);
                }
            }
            if live == 0 || is_prerelease(version) {
                continue;
            }
            out.push(release(
                version,
                version,
                live_dates.into_iter().max(),
                false,
                true,
            ));
        }
    }
    Ok(out)
}

/// npm versions: anything after `-` is a pre-release
/// (`15.0.0-canary.1`, `-next.0`). A document without the
/// `versions` object is a malformed answer, never an empty
/// release list; a `time` that is present but not an object is
/// malformed too, as are an empty version, a non-object version
/// entry, and a wrong-type time entry.
fn parse_npm_doc(doc: &serde_json::Value) -> Result<Vec<Release>, String> {
    let mut out = Vec::new();
    let times = match doc.get("time") {
        None => None,
        Some(value) => Some(value.as_object().ok_or_else(|| {
            "npm time is not an object: the upstream answer is malformed".to_string()
        })?),
    };
    let Some(versions) = doc.get("versions").and_then(|v| v.as_object()) else {
        return Err(
            "npm document has no versions object: the upstream answer is malformed".to_string(),
        );
    };
    {
        for (version, entry) in versions {
            identity(version, "npm version")?;
            if !entry.is_object() {
                return Err(format!(
                    "npm version entry for {} is not an object: the upstream answer is malformed",
                    flatten_one_line(version)
                ));
            }
            let date = date_field(times.and_then(|t| t.get(version)), "npm time entry")?;
            if version.contains('-') || is_prerelease(version) {
                continue;
            }
            out.push(release(version, version, date, false, true));
        }
    }
    Ok(out)
}

/// crates.io versions: yanked and pre-release versions are dropped.
/// A document without the `versions` list, or a version entry
/// without its `num`, is a malformed answer, never an empty or
/// shortened release list; an empty `num`, a non-bool yanked
/// flag, or a wrong-type `created_at` is malformed too.
fn parse_crates(doc: &serde_json::Value) -> Result<Vec<Release>, String> {
    let mut out = Vec::new();
    let Some(versions) = doc.get("versions").and_then(|v| v.as_array()) else {
        return Err(
            "crates.io document has no versions list: the upstream answer is malformed".to_string(),
        );
    };
    {
        for item in versions {
            let Some(num) = item.get("num").and_then(|v| v.as_str()) else {
                return Err(
                    "crates.io version entry has no num: the upstream answer is malformed"
                        .to_string(),
                );
            };
            identity(num, "crates.io version num")?;
            let yanked = flag_field(item, "yanked", "crates.io version")?;
            let date = date_field(item.get("created_at"), "crates.io version created_at")?;
            if num.contains('-') || yanked || is_prerelease(num) {
                continue;
            }
            out.push(release(num, num, date, false, true));
        }
    }
    Ok(out)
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
            .ok_or_else(|| {
                format!(
                    "github {owner}/{}: tags returned 404 after releases answered: the upstream answer is malformed",
                    source.name
                )
            })?;
            parse_github(&releases, &tags, source.tag_prefix.as_deref())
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
            parse_gitlab(&tags, source.tag_prefix.as_deref())
        }
        UpstreamKind::PyPI => {
            let doc = get_json(
                client,
                &format!("https://pypi.org/pypi/{}/json", source.name),
                &budget,
            )?
            .ok_or_else(|| format!("pypi {}: no such project", source.name))?;
            parse_pypi(&doc)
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
            parse_npm_doc(&doc)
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
            parse_crates(&doc)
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
        )
        .expect("github doc");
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
        let out = parse_gitlab(tags.as_array().unwrap(), Some("v")).expect("gitlab doc");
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
        let out = parse_pypi(&doc).expect("pypi doc");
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
        let out = parse_npm_doc(&doc).expect("npm doc");
        assert_eq!(out.len(), 2);
        let doc = serde_json::json!({
            "versions": [
                {"num": "1.1", "yanked": false, "created_at": "2026-01-01T00:00:00.000000Z"},
                {"num": "1.2.0-beta.1", "yanked": false, "created_at": "2026-01-02T00:00:00.000000Z"},
                {"num": "1.3", "yanked": true, "created_at": "2026-01-03T00:00:00.000000Z"}
            ]
        });
        let out = parse_crates(&doc).expect("crates doc");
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

    #[test]
    fn malformed_registry_docs_are_errors() {
        for (kind, url, body) in [
            (UpstreamKind::PyPI, "https://pypi.org/pypi/thing/json", "{}"),
            (
                UpstreamKind::PyPI,
                "https://pypi.org/pypi/thing/json",
                r#"{"releases": []}"#,
            ),
            (UpstreamKind::Npm, "https://registry.npmjs.org/thing", "{}"),
            (
                UpstreamKind::Npm,
                "https://registry.npmjs.org/thing",
                r#"{"versions": []}"#,
            ),
            (
                UpstreamKind::Crates,
                "https://crates.io/api/v1/crates/thing",
                "{}",
            ),
            (
                UpstreamKind::Crates,
                "https://crates.io/api/v1/crates/thing",
                r#"{"versions": {}}"#,
            ),
        ] {
            let client = FakeHttp::new().with_get(url, body);
            let err = list_releases(&client, &source(kind, None, "thing"))
                .expect_err("malformed registry doc must error");
            assert!(err.contains("malformed"), "{err}");
        }
    }

    #[test]
    fn malformed_forge_entries_are_errors() {
        let err = parse_github(&[serde_json::json!({"draft": false})], &[], None)
            .expect_err("release without tag_name");
        assert!(err.contains("malformed"), "{err}");
        let err = parse_github(&[], &[serde_json::json!({})], None).expect_err("tag without name");
        assert!(err.contains("malformed"), "{err}");
        let err = parse_gitlab(&[serde_json::json!({})], None).expect_err("tag without name");
        assert!(err.contains("malformed"), "{err}");
    }

    #[test]
    fn malformed_inner_shapes_are_errors() {
        // Empty identity fields.
        for err in [
            parse_github(&[serde_json::json!({"tag_name": ""})], &[], None),
            parse_github(&[], &[serde_json::json!({"name": ""})], None),
            parse_gitlab(&[serde_json::json!({"name": " "})], None),
            parse_pypi(&serde_json::json!({"releases": {"": [{"yanked": false}]}})),
            parse_npm_doc(&serde_json::json!({"versions": {"": {}}})),
            parse_crates(&serde_json::json!({"versions": [{"num": ""}]})),
        ] {
            let err = err.expect_err("empty identity must error");
            assert!(err.contains("malformed"), "{err}");
        }
        // Non-bool flag fields.
        for err in [
            parse_github(
                &[serde_json::json!({"tag_name": "v1.0", "draft": "yes"})],
                &[],
                None,
            ),
            parse_github(
                &[serde_json::json!({"tag_name": "v1.0", "prerelease": 1})],
                &[],
                None,
            ),
            parse_pypi(&serde_json::json!({"releases": {"1.0": [{"yanked": "no"}]}})),
            parse_crates(&serde_json::json!({"versions": [{"num": "1.0", "yanked": "no"}]})),
        ] {
            let err = err.expect_err("non-bool flag must error");
            assert!(err.contains("malformed"), "{err}");
        }
        // Non-object container entries.
        for err in [
            parse_pypi(&serde_json::json!({"releases": {"1.0": [42]}})),
            parse_npm_doc(&serde_json::json!({"versions": {"1.0": 42}})),
            parse_gitlab(&[serde_json::json!({"name": "v1.0", "commit": 42})], None),
        ] {
            let err = err.expect_err("non-object entry must error");
            assert!(err.contains("malformed"), "{err}");
        }
        // Wrong-type date fields.
        for err in [
            parse_github(
                &[serde_json::json!({"tag_name": "v1.0", "published_at": 42})],
                &[],
                None,
            ),
            parse_pypi(
                &serde_json::json!({"releases": {"1.0": [{"yanked": false, "upload_time_iso_8601": 42}]}}),
            ),
            parse_npm_doc(&serde_json::json!({"versions": {"1.0": {}}, "time": {"1.0": 42}})),
            parse_crates(&serde_json::json!({"versions": [{"num": "1.0", "created_at": 42}]})),
        ] {
            let err = err.expect_err("wrong-type date must error");
            assert!(err.contains("malformed"), "{err}");
        }
    }

    #[test]
    fn paged_404_after_page_one_and_exact_cap_proof() {
        let full = serde_json::Value::Array((0..100).map(serde_json::Value::from).collect());
        // 404 on page 2 after a full page 1: silent truncation today.
        let err = paged_json(
            |page| Ok(if page == 1 { Some(full.clone()) } else { None }),
            10,
        )
        .expect_err("404 past page 1 must error");
        assert!(err.contains("404"), "{err}");
        // Exactly cap*100 entries: the proof page is empty, list returns.
        let out = paged_json(
            |page| {
                Ok(Some(if page <= 2 {
                    full.clone()
                } else {
                    serde_json::json!([])
                }))
            },
            2,
        )
        .expect("exactly at cap")
        .expect("some");
        assert_eq!(out.len(), 200);
        // One entry on the proof page: over the cap.
        let err = paged_json(
            |page| {
                Ok(Some(if page <= 2 {
                    full.clone()
                } else {
                    serde_json::json!([1])
                }))
            },
            2,
        )
        .expect_err("past the cap");
        assert!(err.contains("more than 200 entries"), "{err}");
    }

    #[test]
    fn github_tags_404_is_an_error() {
        let client = FakeHttp::new()
            .with_get(
                "https://api.github.com/repos/someone/thing/releases?per_page=100&page=1",
                r#"[{"tag_name": "v1.2.0", "published_at": "2026-01-02T03:04:05Z", "prerelease": false, "draft": false}]"#,
            )
            .with_get_error(
                "https://api.github.com/repos/someone/thing/tags?per_page=100&page=1",
                ErrorKind::NotFound,
            );
        let err = list_releases(
            &client,
            &source(UpstreamKind::GitHub, Some("someone"), "thing"),
        )
        .expect_err("tags 404 must error");
        assert!(err.contains("tags"), "{err}");
    }
}
