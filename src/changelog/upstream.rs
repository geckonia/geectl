//! Upstream releases for the UpstreamReleases rule: where a spec's sources live,
//! and every release they publish.
//!
//! This is the `changes-range.py` half of the packaging skill, ported
//! to the deterministic layer: the source a spec names (Source0's
//! registry or forge, else `URL:`'s forge, else the `_service`
//! obs_scm url), the tag scheme it declares, and the release list
//! each source answers with. Drafts, yanked versions and pre-releases
//! are dropped at fetch time, exactly as the script drops them; a
//! release GitHub flags as a pre-release keeps its flag, since
//! whether it counts depends on the package (the UpstreamReleases rule decides
//! that from the fetched list, it does not re-fetch).
//!
//! The fetch needs the network, so it lives outside the pure rule:
//! the caller fetches once and hands the outcome to `validate` as an
//! [`UpstreamReleases`]. A failed lookup is a skip with a reason,
//! never a clean pass — and the commit gate never fetches at all, so
//! an offline commit stays possible.

use crate::error::ErrorKind;
use crate::http::HttpClient;

/// One upstream release: the version it publishes, the tag that
/// carries it, when it was published (normalized to
/// `YYYY-MM-DDTHH:MM:SS+00:00`, `None` when the source dates
/// nothing — a bare tag), whether the source flags it as a
/// pre-release, and whether a release object exists for it (a
/// version tag with no release object is still a version the update
/// crosses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub tag: String,
    pub date: Option<String>,
    pub flagged: bool,
    pub object: bool,
}

/// Where the releases come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamKind {
    GitHub,
    GitLab,
    PyPI,
    Npm,
    Crates,
}

/// The upstream source a spec names: its kind, its host (GitHub
/// owner and GitLab host; `None` for the registries), its name, and
/// the tag prefix the spec declares (`None` when no tag scheme is
/// known, `Some("")` for bare version tags).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamSource {
    pub kind: UpstreamKind,
    pub host: Option<String>,
    pub name: String,
    pub tag_prefix: Option<String>,
}

/// The outcome of the upstream lookup the caller hands to the UpstreamReleases
/// rule. `Fetched` carries the release list and the tag prefix the
/// spec declares; the other two are skips with a reason, never a
/// clean pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamReleases {
    Fetched {
        releases: Vec<Release>,
        tag_prefix: Option<String>,
    },
    LookupFailed(String),
    NoUpstream,
}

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

/// A forge version is a release only when it is a number: not a
/// fork's `7.1.1.noahp`, a registry patch's `1.1.0.bcr.1`, or a
/// release GitHub does not flag but whose name says otherwise
/// (`v2.0.0rc1`, `v1.2.7-nightly.1`).
fn is_numeric_version(version: &str) -> bool {
    !version.is_empty()
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Strip any non-digit prefix: `v1.2` -> `1.2`,
/// `flowgrind-0.8.2` -> `0.8.2`.
fn norm(version: &str) -> &str {
    let stripped = version.trim_start_matches(|c: char| !c.is_ascii_digit());
    if stripped.is_empty() {
        version
    } else {
        stripped
    }
}

/// True when the version reads as a pre-release: `rc`, `alpha`,
/// `beta`, `dev`, `pre` at a segment boundary, or a trailing
/// `a<n>` / `b<n>`. PEP 440 spells pre-releases without a separator
/// (`1.2rc1`, `2.0a1`).
fn is_prerelease(version: &str) -> bool {
    let lower = version.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let is_boundary = |i: usize| i == 0 || matches!(bytes[i - 1], b'.' | b'-' | b'_' | b'~');
    let mut i = 0;
    while i < bytes.len() {
        if is_boundary(i) {
            for marker in ["rc", "alpha", "beta", "dev", "pre"] {
                if lower[i..].starts_with(marker) {
                    return true;
                }
            }
            if matches!(bytes[i], b'a' | b'b') {
                let rest = &lower[i + 1..];
                if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// PEP 440 pre-releases without a separator: a digit followed by a
/// pre-release marker and optional digits to the end (`1.2rc1`,
/// `2.0a1`).
fn is_pep440_pre(version: &str) -> bool {
    let lower = version.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_digit() {
            continue;
        }
        let rest = &lower[i + 1..];
        for marker in [
            "rc", "alpha", "beta", "pre", "preview", "dev", "a", "b", "c",
        ] {
            if let Some(after) = rest.strip_prefix(marker) {
                if after.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Normalize an ISO-8601 timestamp to `YYYY-MM-DDTHH:MM:SS+00:00`
/// for lexicographic comparison. A non-UTC offset is converted to
/// UTC, like the script's `parse_date`; `None` when the timestamp
/// does not parse or carries no offset: an undated release never
/// counts as published after the new one, so an unparsable date
/// reads as no date instead of failing the lookup.
pub(crate) fn normalize_date(value: &str) -> Option<String> {
    let value = value.trim();
    let (head, offset_secs) = match value.strip_suffix('Z') {
        Some(head) => (head, 0),
        None => {
            let at = value.rfind(['+', '-'])?;
            if at <= 10 {
                return None;
            }
            let offset = &value[at..];
            let sign = if offset.starts_with('-') { -1 } else { 1 };
            let digits: Vec<&str> = offset[1..].split(':').collect();
            if !(2..=3).contains(&digits.len())
                || digits
                    .iter()
                    .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_digit()))
            {
                return None;
            }
            let hours: i64 = digits[0].parse().ok()?;
            let minutes: i64 = digits[1].parse().ok()?;
            let seconds: i64 = if digits.len() == 3 {
                digits[2].parse().ok()?
            } else {
                0
            };
            if hours > 23 || minutes > 59 || seconds > 59 {
                return None;
            }
            (&value[..at], sign * (hours * 3600 + minutes * 60 + seconds))
        }
    };
    let (date_time, _) = match head.split_once('.') {
        Some((before, frac)) if frac.bytes().all(|b| b.is_ascii_digit()) => (before, ()),
        Some(_) => return None,
        None => (head, ()),
    };
    let mut parts = date_time.split('T');
    let date = parts.next()?;
    let time = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let date_parts: Vec<&str> = date.split('-').collect();
    let time_parts: Vec<&str> = time.split(':').collect();
    if date_parts.len() != 3
        || time_parts.len() != 3
        || date_parts[0].len() != 4
        || date_parts[1].len() != 2
        || date_parts[2].len() != 2
        || time_parts.iter().any(|p| p.len() != 2)
        || !date_parts
            .iter()
            .chain(time_parts.iter())
            .all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let year: i64 = date_parts[0].parse().ok()?;
    let month: i64 = date_parts[1].parse().ok()?;
    let day: i64 = date_parts[2].parse().ok()?;
    let hour: i64 = time_parts[0].parse().ok()?;
    let minute: i64 = time_parts[1].parse().ok()?;
    let second: i64 = time_parts[2].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => unreachable!(),
    };
    if day > max_day {
        return None;
    }
    let epoch = days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second
        - offset_secs;
    let days = epoch.div_euclid(86400);
    let secs = epoch.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}+00:00",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    ))
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm); the inverse is [`civil_from_days`].
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let mp = (month + 9).rem_euclid(12);
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The civil date for days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn release(version: &str, tag: &str, date: Option<String>, flagged: bool, object: bool) -> Release {
    Release {
        version: version.to_string(),
        tag: tag.to_string(),
        date,
        flagged,
        object,
    }
}

/// The literal text before `%{version}` in a tags/archive URL, or
/// `None` when the URL declares no tag scheme. Order matters:
/// `/archive/refs/tags/PREFIX%{version}` must hit the tags
/// alternative, not swallow the path as an `/archive/` prefix. OBS
/// `#/rename` fragments are ignored so the path, not the local
/// filename, wins.
fn tag_prefix(url: &str) -> Option<String> {
    if !url.to_ascii_lowercase().contains("%{version}") {
        return None;
    }
    let main = url.split('#').next().unwrap_or(url);
    let lower = main.to_ascii_lowercase();
    for pattern in [
        "/refs/tags/",
        "/tags/",
        "/releases/download/",
        "/-/archive/",
        "/archive/",
    ] {
        // The script's `re.search` tries every occurrence: a first
        // `/tags/` with a `/` before `%{version}` does not end the
        // search, the next one may match.
        let mut at = 0;
        while let Some(found) = lower[at..].find(pattern) {
            let start = at + found;
            let after_start = start + pattern.len();
            let Some(end) = lower[after_start..].find("%{version}") else {
                break;
            };
            let prefix = &main[after_start..after_start + end];
            if !prefix.contains('/') {
                return Some(prefix.to_string());
            }
            at = after_start;
        }
    }
    None
}

/// True if the tag follows the declared scheme: `{prefix}` followed
/// by a digit. `startswith` alone is wrong: prefix `rust-v` would
/// accept `rust-vrust-v…` and a looser `rust` prefix would accept
/// `rusty-v8-…`. No prefix means no filter (the spec did not declare
/// a tag scheme).
fn tag_matches_prefix(tag: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let Some(rest) = tag.strip_prefix(prefix) else {
        return false;
    };
    rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// `None`: no tag scheme known; `""`: bare version tags; else
/// `tag_matches_prefix`.
fn in_scheme(tag: &str, prefix: Option<&str>) -> bool {
    match prefix {
        None => true,
        Some("") => tag.bytes().next().is_some_and(|b| b.is_ascii_digit()),
        Some(prefix) => tag_matches_prefix(tag, prefix),
    }
}

/// The version a tag carries under the declared scheme: the tag past
/// the prefix, or the tag with its non-digit prefix stripped when no
/// scheme is known.
fn tag_version<'a>(tag: &'a str, prefix: Option<&str>) -> &'a str {
    match prefix {
        Some(prefix) => tag.strip_prefix(prefix).unwrap_or(tag),
        None => norm(tag),
    }
}

/// Percent-decode a URL segment (`%2F` -> `/`, `+` stays a plus).
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap_or(0);
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap_or(0);
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `(kind, host, name)` for a single URL, or `None`.
fn parse_forge(candidate: &str) -> Option<(UpstreamKind, Option<String>, String)> {
    if candidate.is_empty() {
        return None;
    }
    if let Some(rest) = candidate.split_once("github.com/") {
        let path = rest.1.split(['#', '?']).next().unwrap_or(rest.1);
        let mut segments = path.split('/');
        let owner = segments.next().unwrap_or("");
        let repo = segments.next().unwrap_or("");
        if !owner.is_empty() && !repo.is_empty() {
            return Some((
                UpstreamKind::GitHub,
                Some(owner.to_string()),
                repo.strip_suffix(".git").unwrap_or(repo).to_string(),
            ));
        }
    }
    if candidate.contains("gitlab") {
        let lower = candidate.to_ascii_lowercase();
        if let Some(host_start) = lower.find("gitlab.") {
            let host_end = candidate[host_start..]
                .find('/')
                .map(|at| host_start + at)
                .unwrap_or(candidate.len());
            let host = &candidate[host_start..host_end];
            let path = &candidate[host_end..];
            let path = path.strip_prefix('/').unwrap_or(path);
            let mut end = path.len();
            for marker in ["/-/", ".git", "/archive", "?", "#"] {
                if let Some(at) = path.find(marker) {
                    end = end.min(at);
                }
            }
            let project = path[..end].trim_matches('/').to_string();
            if !host.is_empty() && !project.is_empty() {
                return Some((UpstreamKind::GitLab, Some(host.to_string()), project));
            }
        }
    }
    if let Some(name) = parse_npm(candidate) {
        return Some((UpstreamKind::Npm, None, name));
    }
    if let Some(rest) = candidate.split_once("crates.io/crates/") {
        let name = rest
            .1
            .split(['/', '#', '?'])
            .next()
            .unwrap_or("")
            .to_string();
        if !name.is_empty() {
            return Some((UpstreamKind::Crates, None, name));
        }
    }
    if candidate.contains("pythonhosted.org")
        || candidate.contains("pypi.org")
        || candidate.contains("pypi.python.org")
    {
        for marker in ["packages/source/", "pypi.org/project/", "pypi.org/pypi/"] {
            if let Some(at) = candidate.find(marker) {
                let rest = &candidate[at + marker.len()..];
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    .collect();
                if !name.is_empty() {
                    // `packages/source/<letter>/` carries a one-letter
                    // directory before the name; the marker above
                    // stops at it, so take the segment after it.
                    if marker == "packages/source/" {
                        let mut segments = rest.split('/');
                        let _letter = segments.next();
                        let name = segments.next().unwrap_or("").to_string();
                        if !name.is_empty() {
                            return Some((UpstreamKind::PyPI, None, name));
                        }
                        continue;
                    }
                    return Some((UpstreamKind::PyPI, None, name));
                }
            }
        }
    }
    None
}

/// An npm package name from a `registry.npmjs.org` or
/// `npmjs.com/package/…` URL.
fn parse_npm(candidate: &str) -> Option<String> {
    for marker in ["npmjs.com/package/", "registry.npmjs.org/"] {
        if let Some(at) = candidate.find(marker) {
            let rest = &candidate[at + marker.len()..];
            let raw: String = rest
                .split(['/', '#', '?'])
                .take(2)
                .collect::<Vec<_>>()
                .join("/");
            // A scoped name keeps its slash; an unscoped name is one
            // segment. The registry path keeps `@scope/name` whole,
            // so take up to two segments when the first starts with
            // `@`, else one.
            let name = if raw.starts_with('@') {
                raw
            } else {
                raw.split('/').next().unwrap_or("").to_string()
            };
            let name = percent_decode(&name);
            if !name.is_empty() && name != "-" && name != "-v1" {
                return Some(name);
            }
        }
    }
    None
}

/// `(url, revision)` from a `_service` obs_scm/tar_scm block, else
/// `(None, None)`. A pinned-snapshot package often has no
/// forge-resolvable spec at all while the real upstream sits in
/// `_service`.
fn service_scm_url(text: &str) -> (Option<String>, Option<String>) {
    fn param(text: &str, wanted: &str) -> Option<String> {
        let lower = text.to_ascii_lowercase();
        let mut at = 0;
        while let Some(found) = lower[at..].find("<param") {
            let tag_start = at + found;
            let tag_end = tag_start + lower[tag_start..].find('>')?;
            let tag = &text[tag_start..tag_end];
            let tag_lower = tag.to_ascii_lowercase();
            if let Some(name_at) = tag_lower.find("name") {
                let after = tag_lower[name_at + 4..].trim_start();
                if let Some(value) = after.strip_prefix('=') {
                    let value = value.trim_start();
                    let quote = value.chars().next()?;
                    if quote == '"' || quote == '\'' {
                        let rest = &value[1..];
                        if let Some(end) = rest.find(quote) {
                            if rest[..end].eq_ignore_ascii_case(wanted) {
                                let content_start = tag_end + 1;
                                let close = lower[content_start..]
                                    .find("</param>")
                                    .map(|at| content_start + at)
                                    .unwrap_or(text.len());
                                let content = text[content_start..close]
                                    .split_whitespace()
                                    .next()
                                    .unwrap_or("")
                                    .to_string();
                                if !content.is_empty() {
                                    return Some(content);
                                }
                            }
                        }
                    }
                }
            }
            at = tag_end + 1;
        }
        None
    }
    (param(text, "url"), param(text, "revision"))
}

/// Expand the spec's own `%define`/`%global`, `%{name}` and
/// `%{url}` in a tag value. Text only, nothing is evaluated.
/// `%{version}` is left as written: `tag_prefix` reads the tag
/// scheme from it.
fn expand_macros(value: &str, defs: &std::collections::HashMap<String, Option<String>>) -> String {
    let mut value = value.to_string();
    for _ in 0..5 {
        let mut out = String::with_capacity(value.len());
        let mut changed = false;
        let mut i = 0;
        while i < value.len() {
            let rest = &value[i..];
            let Some(after_pct) = rest.strip_prefix('%') else {
                // The next whole char, so non-ASCII survives.
                if let Some(ch) = rest.chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            };
            if after_pct.starts_with('%') {
                // `%%` is a literal `%%`: the `{name}` after it is
                // never expanded.
                out.push_str("%%");
                i += 2;
                continue;
            }
            if let Some(braced) = after_pct.strip_prefix('{') {
                if let Some(end) = braced.find('}') {
                    let inner = &braced[..end];
                    let (optional, key) = match inner.strip_prefix('?') {
                        Some(key) => (true, key),
                        None => (false, inner),
                    };
                    let whole = &value[i..i + 2 + end + 1];
                    if key == "version" || key.is_empty() {
                        out.push_str(whole);
                        i += 2 + end + 1;
                        continue;
                    }
                    match defs.get(key) {
                        Some(Some(val)) if !val.contains("%(") && !val.contains("%{lua") => {
                            out.push_str(val);
                            changed = true;
                        }
                        Some(None) => {
                            out.push_str(whole);
                        }
                        _ => {
                            if optional {
                                changed = true;
                            } else {
                                out.push_str(whole);
                            }
                        }
                    }
                    i += 2 + end + 1;
                    continue;
                }
                // No closing `}`: the `%` is literal text.
                out.push('%');
                i += 1;
                continue;
            }
            let name_len = after_pct
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if name_len > 0 {
                let key = &after_pct[..name_len];
                let whole = &value[i..i + 1 + name_len];
                if key == "version" {
                    out.push_str(whole);
                } else {
                    match defs.get(key) {
                        Some(Some(val)) if !val.contains("%(") && !val.contains("%{lua") => {
                            out.push_str(val);
                            changed = true;
                        }
                        _ => {
                            out.push_str(whole);
                        }
                    }
                }
                i += 1 + name_len;
                continue;
            }
            out.push('%');
            i += 1;
        }
        if !changed {
            return out;
        }
        value = out;
    }
    value
}

/// `(name, version, url, source0)` from raw spec text, with the
/// spec's own macros expanded. First occurrence wins for the tags.
fn spec_facts(
    text: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let mut defs: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut name = None;
    let mut version = None;
    let mut url = None;
    let mut src = None;
    for line in text.lines() {
        if let Some(rest) = line
            .strip_prefix("%global")
            .or_else(|| line.strip_prefix("%define"))
        {
            let rest = rest.trim_start();
            if let Some((key, val)) = rest.split_once(|c: char| c.is_whitespace()) {
                let val = val.trim().to_string();
                let entry = defs.entry(key.to_string()).or_insert(Some(val.clone()));
                if *entry != Some(val) {
                    *entry = None;
                }
            }
            continue;
        }
        let tag = |line: &str, tag: &str| -> Option<String> {
            let head = line.get(..tag.len())?;
            if !head.eq_ignore_ascii_case(tag) {
                return None;
            }
            let rest = line[tag.len()..].strip_prefix(':')?;
            rest.split_whitespace().next().map(str::to_string)
        };
        if name.is_none() {
            name = tag(line, "Name");
        }
        if version.is_none() {
            version = tag(line, "Version");
        }
        if url.is_none() {
            url = tag(line, "URL");
        }
        if src.is_none() {
            src = tag(line, "Source0").or_else(|| tag(line, "Source"));
        }
    }
    if let Some(value) = name.take() {
        let expanded = expand_macros(&value, &defs);
        defs.insert("name".to_string(), Some(expanded.clone()));
        name = Some(expanded);
    }
    if let Some(value) = url.take() {
        let expanded = expand_macros(&value, &defs);
        defs.insert("url".to_string(), Some(expanded.clone()));
        url = Some(expanded);
    }
    if let Some(value) = version.take() {
        version = Some(expand_macros(&value, &defs));
    }
    if let Some(value) = src.take() {
        src = Some(expand_macros(&value, &defs));
    }
    (name, version, url, src)
}

/// The upstream source a spec names, or `None` when neither
/// Source0, `URL:` nor a `_service` obs_scm url names GitHub,
/// GitLab, PyPI, npm or crates.io. Source0 wins over `URL:`, which
/// wins over `_service`; a name still carrying a macro is no
/// identity. The tag scheme is read from the winning candidate
/// only.
pub fn detect_source(spec_text: &str, service_text: Option<&str>) -> Option<UpstreamSource> {
    let (_name, version, url, src) = spec_facts(spec_text);
    let (scm_url, rev) = service_text.map(service_scm_url).unwrap_or((None, None));
    let mut forge = None;
    let mut winner = 0;
    for (index, candidate) in [&src, &url, &scm_url].iter().enumerate() {
        let Some(candidate) = candidate else {
            continue;
        };
        let Some(parsed) = parse_forge(candidate) else {
            continue;
        };
        let (kind, host, name) = parsed;
        let host_name = format!("{}{}", host.as_deref().unwrap_or(""), name);
        if host_name.contains('%') {
            continue;
        }
        forge = Some((kind, host, name));
        winner = index;
        break;
    }
    let (kind, host, name) = forge?;
    // The tag scheme belongs to the forge that won: Source0 naming
    // forge A and URL naming forge B with a `v%{version}` scheme must
    // not lend B's prefix to A's releases (over-filtered releases,
    // false MISSING). The pinned revision's tag is a scheme only
    // when `_service` won.
    let prefix = match winner {
        0 => src.as_deref().and_then(tag_prefix),
        1 => url.as_deref().and_then(tag_prefix),
        _ => match (&rev, &version) {
            (Some(rev), Some(version)) => {
                let rev = rev.strip_prefix("refs/tags/").unwrap_or(rev);
                rev.strip_suffix(version.as_str()).map(str::to_string)
            }
            _ => None,
        },
    };
    Some(UpstreamSource {
        kind,
        host,
        name,
        tag_prefix: prefix,
    })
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
            if live.is_empty() || is_prerelease(version) || is_pep440_pre(version) {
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
    fn normalize_date_handles_the_formats_the_sources_return() {
        assert_eq!(
            normalize_date("2026-01-02T03:04:05Z"),
            Some("2026-01-02T03:04:05+00:00".to_string())
        );
        assert_eq!(
            normalize_date("2026-01-02T03:04:05.123456+00:00"),
            Some("2026-01-02T03:04:05+00:00".to_string())
        );
        assert_eq!(
            normalize_date("2026-01-02T03:04:05-00:00"),
            Some("2026-01-02T03:04:05+00:00".to_string())
        );
        // A non-UTC offset converts to UTC, like the script's
        // `parse_date` — including across midnight.
        assert_eq!(
            normalize_date("2026-01-02T03:04:05+02:00"),
            Some("2026-01-02T01:04:05+00:00".to_string())
        );
        assert_eq!(
            normalize_date("2026-01-02T01:04:05+05:00"),
            Some("2026-01-01T20:04:05+00:00".to_string())
        );
        assert_eq!(
            normalize_date("2026-01-02T03:04:05-05:30"),
            Some("2026-01-02T08:34:05+00:00".to_string())
        );
        assert_eq!(normalize_date("not a date"), None);
        assert_eq!(normalize_date("2026-01-02"), None);
        assert_eq!(normalize_date("2026-13-02T03:04:05Z"), None);
        // The day must exist in its month: 2026 is no leap year.
        assert_eq!(normalize_date("2026-04-31T03:04:05Z"), None);
        assert_eq!(normalize_date("2026-02-29T03:04:05Z"), None);
        assert_eq!(
            normalize_date("2024-02-29T03:04:05Z"),
            Some("2024-02-29T03:04:05+00:00".to_string())
        );
        // The offset itself must be a real one; seconds are accepted.
        assert_eq!(normalize_date("2026-01-02T03:04:05+25:00"), None);
        assert_eq!(normalize_date("2026-01-02T03:04:05+02:99"), None);
        assert_eq!(
            normalize_date("2026-01-02T03:04:05+02:00:30"),
            Some("2026-01-02T01:03:35+00:00".to_string())
        );
    }

    #[test]
    fn prerelease_markers_match_the_script() {
        // The script's PRERELEASE needs a segment boundary before
        // the marker: `1.2rc1` and `2.0a1` are NOT hits here — the
        // PEP 440 spelling is the `is_pep440_pre` half, PyPI-only.
        for version in [
            "1.0.0-beta.2",
            "3.0~dev1",
            "1.0-pre",
            "1.0.rc1",
            "2.0.0-alpha.1",
        ] {
            assert!(is_prerelease(version), "{version}");
        }
        for version in [
            "1.2.3", "1.0", "2.0.0", "1.2.3-1", "1.2rc1", "2.0a1", "4.0b2",
        ] {
            assert!(!is_prerelease(version), "{version}");
        }
        assert!(is_pep440_pre("1.2rc1"));
        assert!(is_pep440_pre("2.0a1"));
        assert!(!is_pep440_pre("1.2.3"));
        assert!(!is_pep440_pre("1.2-3"));
    }

    #[test]
    fn tag_prefix_reads_the_scheme_from_the_url() {
        assert_eq!(
            tag_prefix("https://github.com/o/r/archive/refs/tags/v%{version}.tar.gz"),
            Some("v".to_string())
        );
        assert_eq!(
            tag_prefix("https://github.com/o/r/archive/refs/tags/rust-v%{version}.tar.gz"),
            Some("rust-v".to_string())
        );
        assert_eq!(
            tag_prefix("https://example.com/releases/download/%{version}/f.tar.gz"),
            Some("".to_string())
        );
        assert_eq!(
            tag_prefix("https://example.com/a.tar.gz#/rename-1.2.tar.gz"),
            None
        );
        assert_eq!(tag_prefix("https://example.com/a-1.2.tar.gz"), None);
        // A first `/tags/` with a `/` before `%{version}` does not
        // end the search: the later one matches.
        assert_eq!(
            tag_prefix("https://example.com/tags/a/b/tags/v%{version}.tar.gz"),
            Some("v".to_string())
        );
    }

    #[test]
    fn tag_scheme_matching_rejects_lookalikes() {
        assert!(tag_matches_prefix("rust-v1.2.3", "rust-v"));
        assert!(!tag_matches_prefix("rust-vrust-v1.2", "rust-v"));
        assert!(!tag_matches_prefix("rusty-v8-1", "rust"));
        assert!(tag_matches_prefix("1.2.3", ""));
        assert!(in_scheme("v1.2.3", None));
        assert!(in_scheme("1.2.3", Some("")));
        assert!(!in_scheme("x1.2.3", Some("")));
        assert_eq!(tag_version("v1.2.3", None), "1.2.3");
        assert_eq!(tag_version("rust-v1.2.3", Some("rust-v")), "1.2.3");
    }

    #[test]
    fn parse_forge_reads_each_source_shape() {
        assert_eq!(
            parse_forge("https://github.com/someone/thing"),
            Some((
                UpstreamKind::GitHub,
                Some("someone".to_string()),
                "thing".to_string()
            ))
        );
        assert_eq!(
            parse_forge("https://github.com/someone/thing.git"),
            Some((
                UpstreamKind::GitHub,
                Some("someone".to_string()),
                "thing".to_string()
            ))
        );
        assert_eq!(
            parse_forge("https://gitlab.gnome.org/GNOME/glib/-/archive/1.2/glib-1.2.tar.xz"),
            Some((
                UpstreamKind::GitLab,
                Some("gitlab.gnome.org".to_string()),
                "GNOME/glib".to_string()
            ))
        );
        assert_eq!(
            parse_forge("https://gitlab.gnome.org/GNOME/glib?x=1"),
            Some((
                UpstreamKind::GitLab,
                Some("gitlab.gnome.org".to_string()),
                "GNOME/glib".to_string()
            ))
        );
        assert_eq!(
            parse_forge("https://registry.npmjs.org/@openai/codex/-/codex-1.0.0.tgz"),
            Some((UpstreamKind::Npm, None, "@openai/codex".to_string()))
        );
        assert_eq!(
            parse_forge("https://www.npmjs.com/package/codex"),
            Some((UpstreamKind::Npm, None, "codex".to_string()))
        );
        assert_eq!(
            parse_forge("https://crates.io/crates/serde"),
            Some((UpstreamKind::Crates, None, "serde".to_string()))
        );
        assert_eq!(
            parse_forge("https://files.pythonhosted.org/packages/source/t/thing/thing-1.2.tar.gz"),
            Some((UpstreamKind::PyPI, None, "thing".to_string()))
        );
        assert_eq!(
            parse_forge("https://pypi.org/project/thing/"),
            Some((UpstreamKind::PyPI, None, "thing".to_string()))
        );
        assert_eq!(parse_forge("https://example.com/thing-1.2.tar.gz"), None);
        assert_eq!(parse_forge("%{name}-%{version}.tar.gz"), None);
    }

    #[test]
    fn service_scm_url_reads_the_obs_scm_block() {
        let text = r#"<service name="obs_scm">
          <param name="url">https://github.com/someone/thing.git</param>
          <param name="revision">refs/tags/v1.2.3</param>
        </service>"#;
        assert_eq!(
            service_scm_url(text),
            (
                Some("https://github.com/someone/thing.git".to_string()),
                Some("refs/tags/v1.2.3".to_string())
            )
        );
        assert_eq!(service_scm_url(""), (None, None));
        assert_eq!(service_scm_url("<service/>"), (None, None));
    }

    #[test]
    fn spec_facts_expands_the_specs_own_macros() {
        let text = "Name:           thing\nVersion:        1.2.3\nURL:            https://github.com/someone/%{name}\n%global scope openai\nSource0:        https://registry.npmjs.org/%{scope}/%{name}/-/%{name}-%{version}.tgz\n";
        let (name, version, url, src) = spec_facts(text);
        assert_eq!(name.as_deref(), Some("thing"));
        assert_eq!(version.as_deref(), Some("1.2.3"));
        assert_eq!(url.as_deref(), Some("https://github.com/someone/thing"));
        assert_eq!(
            src.as_deref(),
            Some("https://registry.npmjs.org/openai/thing/-/thing-%{version}.tgz")
        );
    }

    #[test]
    fn spec_facts_reads_the_first_token_case_insensitively() {
        // A trailing comment is not part of the value, and the tags
        // match case-insensitively, like the script's `(\\S+)` and
        // `re.I` tag regexes.
        let (name, version, url, src) = spec_facts(
            "name: thing\nversion: 1.2.3\nURL: https://github.com/someone/thing # home\nSource0: https://github.com/someone/thing/archive/v%{version}.tar.gz\n",
        );
        assert_eq!(name.as_deref(), Some("thing"));
        assert_eq!(version.as_deref(), Some("1.2.3"));
        assert_eq!(url.as_deref(), Some("https://github.com/someone/thing"));
        assert_eq!(
            src.as_deref(),
            Some("https://github.com/someone/thing/archive/v%{version}.tar.gz")
        );
    }

    #[test]
    fn expand_macros_expands_bare_names_and_keeps_double_percent() {
        let mut defs = std::collections::HashMap::new();
        defs.insert("name".to_string(), Some("thing".to_string()));
        // A bare `%name` expands, like `%{name}`; `%version` stays
        // literal either way.
        assert_eq!(
            expand_macros("https://example.com/%name-%version.tar.gz", &defs),
            "https://example.com/thing-%version.tar.gz"
        );
        // `%%` stays `%%`, and the `{name}` after it never expands.
        assert_eq!(expand_macros("100%%{name}", &defs), "100%%{name}");
        // Non-ASCII survives the expansion.
        assert_eq!(
            expand_macros("https://example.com/café/%{name}.tar.gz", &defs),
            "https://example.com/café/thing.tar.gz"
        );
    }

    #[test]
    fn detect_source_prefers_source0_then_url_then_service() {
        let spec = "Name: thing\nVersion: 1.2.3\nURL: https://github.com/someone/thing\nSource0: https://files.pythonhosted.org/packages/source/t/thing/thing-%{version}.tar.gz\n";
        let found = detect_source(spec, None).expect("a source");
        assert_eq!(found.kind, UpstreamKind::PyPI);
        assert_eq!(found.name, "thing");

        let spec = "Name: thing\nVersion: 1.2.3\nURL: https://github.com/someone/thing\nSource0: thing-%{version}.tar.gz\n";
        let found = detect_source(spec, None).expect("a source");
        assert_eq!(found.kind, UpstreamKind::GitHub);
        assert_eq!(found.tag_prefix.as_deref(), None);

        let spec = "Name: thing\nVersion: 1.2.3\nURL: https://getthing.org\nSource0: thing-%{version}.tar.gz\n";
        let service = "<param name=\"url\">https://github.com/someone/thing.git</param><param name=\"revision\">refs/tags/v1.2.3</param>";
        let found = detect_source(spec, Some(service)).expect("a source");
        assert_eq!(found.kind, UpstreamKind::GitHub);
        assert_eq!(found.tag_prefix.as_deref(), Some("v"));

        // A name still carrying a macro is no identity: `%{name}`
        // expands from the spec's own Name:, so the unexpanded one
        // has to be a macro the spec never defines.
        let spec = "Name: thing\nVersion: 1.2.3\nURL: https://github.com/%{owner}/thing\nSource0: thing-%{version}.tar.gz\n";
        assert_eq!(detect_source(spec, None), None);
        assert_eq!(detect_source("Name: thing\nVersion: 1.2.3\n", None), None);
    }

    #[test]
    fn detect_source_reads_the_prefix_from_the_winning_candidate_only() {
        // Source0 wins and names GitHub bare: the URL's `v` scheme
        // must not leak onto it (over-filtered releases, false
        // MISSING).
        let spec = "Name: thing\nVersion: 1.2.3\nURL: https://github.com/other/thing/archive/refs/tags/v%{version}.tar.gz\nSource0: https://github.com/o/r/archive/refs/tags/1.2.3.tar.gz\n";
        let found = detect_source(spec, None).expect("a source");
        assert_eq!(found.kind, UpstreamKind::GitHub);
        assert_eq!(found.name, "r");
        assert_eq!(found.tag_prefix.as_deref(), None);

        // The winner's own scheme still applies when Source0 wins.
        let spec = "Name: thing\nVersion: 1.2.3\nURL: https://github.com/other/thing\nSource0: https://github.com/o/r/archive/refs/tags/v%{version}.tar.gz\n";
        let found = detect_source(spec, None).expect("a source");
        assert_eq!(found.tag_prefix.as_deref(), Some("v"));

        // URL wins when Source0 names no forge: its scheme applies.
        let spec = "Name: thing\nVersion: 1.2.3\nURL: https://github.com/other/thing/archive/refs/tags/v%{version}.tar.gz\nSource0: thing-%{version}.tar.gz\n";
        let found = detect_source(spec, None).expect("a source");
        assert_eq!(found.kind, UpstreamKind::GitHub);
        assert_eq!(found.tag_prefix.as_deref(), Some("v"));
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
