//! Upstream releases for the upstream-releases rule: where a spec's sources live,
//! and every release they publish.
//!
//! This is the `changes-range.py` half of the packaging skill, ported
//! to the deterministic layer: the source a spec names (Source0's
//! registry or forge, else `URL:`'s forge, else the `_service`
//! obs_scm url), the tag scheme it declares, and the release list
//! each source answers with. Drafts, yanked versions and pre-releases
//! are dropped at fetch time, exactly as the script drops them; a
//! release GitHub flags as a pre-release keeps its flag, since
//! whether it counts depends on the package (the upstream-releases rule decides
//! that from the fetched list, it does not re-fetch).
//!
//! The fetch needs the network, so it lives outside the pure rule:
//! the caller fetches once and hands the outcome to `validate` as an
//! [`UpstreamReleases`]. A failed lookup is a skip with a reason,
//! never a clean pass — and the commit gate never fetches at all, so
//! an offline commit stays possible.

use crate::changelog::spec::parse_spec;
use crate::support::percent_decode;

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

/// The outcome of the upstream lookup the caller hands to the upstream-releases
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

/// A forge version is a release only when it is a number: not a
/// fork's `7.1.1.noahp`, a registry patch's `1.1.0.bcr.1`, or a
/// release GitHub does not flag but whose name says otherwise
/// (`v2.0.0rc1`, `v1.2.7-nightly.1`).
#[doc(hidden)]
pub fn is_numeric_version(version: &str) -> bool {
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

/// Normalize an ISO-8601 timestamp to `YYYY-MM-DDTHH:MM:SS+00:00`
/// for lexicographic comparison. A non-UTC offset is converted to
/// UTC, like the script's `parse_date`; `None` when the timestamp
/// does not parse or carries no offset: an undated release never
/// counts as published after the new one, so an unparsable date
/// reads as no date instead of failing the lookup.
#[doc(hidden)]
pub fn normalize_date(value: &str) -> Option<String> {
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
    // The calendar check is the `time` crate's: the month must name
    // one, the day must exist in it (Feb 29 only in a leap year),
    // and the time must be a real one. The shape rules above — the
    // `T` separator, two-digit fields, the `Z`-or-offset suffix
    // including seconds in the offset — are this function's own
    // policy and stay hand-rolled: `time`'s RFC 3339 parser is
    // looser in places (lowercase `t`/`z`, a space separator) and
    // stricter in one (it rejects offset seconds, which the script's
    // `parse_date` accepts).
    let date = time::Date::from_calendar_date(
        year as i32,
        time::Month::try_from(month as u8).ok()?,
        day as u8,
    )
    .ok()?;
    let time_of_day = time::Time::from_hms(hour as u8, minute as u8, second as u8).ok()?;
    let epoch = time::OffsetDateTime::new_utc(date, time_of_day).unix_timestamp() - offset_secs;
    let utc = time::OffsetDateTime::from_unix_timestamp(epoch).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        utc.year(),
        utc.month() as u8,
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    ))
}

#[doc(hidden)]
pub fn release(
    version: &str,
    tag: &str,
    date: Option<String>,
    flagged: bool,
    object: bool,
) -> Release {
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
    // Every `%{version}` position once: searching the
    // suffix per pattern occurrence is quadratic in
    // repeated `/tags/` segments.
    let version_positions: Vec<usize> = lower
        .match_indices("%{version}")
        .map(|(at, _)| at)
        .collect();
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
            let version_index = version_positions.partition_point(|&at| at < after_start);
            let Some(&version_at) = version_positions.get(version_index) else {
                break;
            };
            let prefix = &main[after_start..version_at];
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
#[doc(hidden)]
pub fn in_scheme(tag: &str, prefix: Option<&str>) -> bool {
    match prefix {
        None => true,
        Some("") => tag.bytes().next().is_some_and(|b| b.is_ascii_digit()),
        Some(prefix) => tag_matches_prefix(tag, prefix),
    }
}

/// The version a tag carries under the declared scheme: the tag past
/// the prefix, or the tag with its non-digit prefix stripped when no
/// scheme is known.
#[doc(hidden)]
pub fn tag_version<'a>(tag: &'a str, prefix: Option<&str>) -> &'a str {
    match prefix {
        Some(prefix) => tag.strip_prefix(prefix).unwrap_or(tag),
        None => norm(tag),
    }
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
                        if let Some(end) = rest.find(quote)
                            && rest[..end].eq_ignore_ascii_case(wanted)
                        {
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
        // One span scan per pass, walked with a cursor:
        // rescanning the suffix per macro is quadratic in
        // adjacent references and cubic in unterminated
        // ones, where every nested `%{` rescans to EOF.
        let spans = crate::document::macro_spans(&value);
        let mut span_at = 0;
        let mut i = 0;
        while i < value.len() {
            let rest = &value[i..];
            // `\%` escapes the percent for both spellings,
            // as in the shared span model (`macro_spans`
            // reports no span for `\%{name}`): copy it
            // literally so the bare branch cannot expand
            // `\%name` either. An escaped backslash is
            // copied whole, leaving a following percent live.
            if rest.starts_with("\\%") || rest.starts_with("\\\\") {
                out.push_str(&rest[..2]);
                i += 2;
                continue;
            }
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
            while span_at < spans.len() && spans[span_at].span.start < i {
                span_at += 1;
            }
            if spans
                .get(span_at)
                .is_some_and(|span| span.span.start == i && !span.exact)
            {
                // An inexact span and everything after it
                // stays literal: expanding a macro inside
                // or after the fallback boundary would pin
                // an identity the exact boundary might
                // place inside the macro.
                out.push_str(rest);
                break;
            }
            if after_pct.starts_with('{') {
                // One macro span under the shared span
                // contract: nested macros and balanced
                // quoted closers end nothing early.
                let span = spans
                    .get(span_at)
                    .filter(|span| span.span.start == i && span.closed);
                if let Some(span) = span {
                    let span_len = span.span.end - i;
                    let inner = &rest[2..span_len - 1];
                    // The negated conditional, in either
                    // marker order, is no form this reader
                    // expands: it stays literal, never read
                    // as the defined-conditional below.
                    if inner.starts_with("!?") || inner.starts_with("?!") {
                        out.push_str(&value[i..i + span_len]);
                        i += span_len;
                        continue;
                    }
                    let (optional, key) = match inner.strip_prefix('?') {
                        Some(key) => (true, key),
                        None => (false, inner),
                    };
                    let whole = &value[i..i + span_len];
                    if key == "version" || key.is_empty() {
                        out.push_str(whole);
                        i += span_len;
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
                    i += span_len;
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

/// The spec's own `%define`/`%global` macros: first definition
/// wins, a redefinition to a different value reads as undefined.
/// Read through the document model, like every other reader:
/// token-exact, exact-case like rpm (`%GLOBAL` defines
/// nothing), indent-tolerant, and a
/// define spelled in changelog prose or a macro body is not
/// a definition and poisons nothing. The one macro scan in
/// the tree — the validator never expands the spec's own
/// macros, so it stays here, beside the one consumer that
/// needs it.
fn collect_defs(text: &str) -> std::collections::HashMap<String, Option<String>> {
    let mut defs: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    for line in crate::document::parse_document(text).lines {
        if !line.context_exact {
            // Definitions past the taint stand in fallback
            // context: collecting one would expand an
            // identity the exact boundary might place in a
            // macro body or changelog prose.
            break;
        }
        if line.macro_depth > 0 || line.continued {
            continue;
        }
        // ParserDirective lines, plus the glued-option
        // spelling (`%define-eg name body`) the document
        // classifies as a plain directive: both judge by
        // the one typed definition reader, so options and
        // parametric forms key the defined name, never an
        // option token.
        let candidate = match &line.kind {
            crate::document::LineKind::ParserDirective(directive)
                if matches!(
                    directive.kind,
                    crate::spec::ParserDirectiveKind::Define
                        | crate::spec::ParserDirectiveKind::Global
                ) =>
            {
                true
            }
            crate::document::LineKind::Directive(_) => true,
            _ => false,
        };
        if !candidate {
            continue;
        }
        if let Some(definition) = crate::spec::parse_macro_definition(line.text)
            && !definition.body.is_empty()
        {
            let val = definition.body.trim().to_string();
            let entry = defs
                .entry(definition.name.to_string())
                .or_insert(Some(val.clone()));
            if *entry != Some(val) {
                *entry = None;
            }
        }
    }
    defs
}

/// `(name, version, url, source0)` from raw spec text, with the
/// spec's own macros expanded. The tags come from the shared
/// [`parse_spec`] — first occurrence wins, up to `%changelog` —
/// so a spec counts as versioned the same way here as in the
/// validator; only the `%define`/`%global` scan stays here, since
/// no other reader expands the spec's own macros.
fn spec_facts(
    text: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let spec = parse_spec(text);
    let mut defs = collect_defs(text);
    let mut name = spec.name;
    let mut version = spec.version;
    let mut url = spec.url;
    let mut src = spec.source0;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::is_prerelease;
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
        // `time`'s range ends at 9999-12-31T23:59:59Z, so an input whose
        // UTC conversion crosses into year 10000 reads as undated.
        assert_eq!(normalize_date("9999-12-31T23:59:59-05:00"), None);
    }

    #[test]
    fn prerelease_markers_are_one_predicate() {
        // One predicate for the script's boundary rule and the PEP
        // 440 no-separator spelling: `1.2rc1` and `2.0a1` are hits
        // here now, not a separate PyPI-only half.
        for version in [
            "1.0.0-beta.2",
            "3.0~dev1",
            "1.0-pre",
            "1.0.rc1",
            "2.0.0-alpha.1",
            "1.2rc1",
            "2.0a1",
            "4.0b2",
        ] {
            assert!(is_prerelease(version), "{version}");
        }
        for version in ["1.2.3", "1.0", "2.0.0", "1.2.3-1", "1.2-3"] {
            assert!(!is_prerelease(version), "{version}");
        }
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
    fn spec_facts_reads_the_first_token_and_stops_at_the_changelog() {
        // The tags come from the shared `parse_spec` now: a
        // trailing comment is not part of the value, a tag inside
        // `%changelog` prose is not a tag, and a lowercase tag
        // reads like its capitalized form — RPM tag names are
        // case-insensitive, the same reading the validator applies.
        let (name, version, url, src) = spec_facts(
            "Name: thing\nVersion: 1.2.3\nURL: https://github.com/someone/thing # home\nSource0: https://github.com/someone/thing/archive/v%{version}.tar.gz\n",
        );
        assert_eq!(name.as_deref(), Some("thing"));
        assert_eq!(version.as_deref(), Some("1.2.3"));
        assert_eq!(url.as_deref(), Some("https://github.com/someone/thing"));
        assert_eq!(
            src.as_deref(),
            Some("https://github.com/someone/thing/archive/v%{version}.tar.gz")
        );
        let (name, version, _, _) =
            spec_facts("Name: thing\n%changelog\n- Update to 2.0\n- Version: 9.9\n");
        assert_eq!(name.as_deref(), Some("thing"));
        assert_eq!(version, None);
        let (name, version, _, _) = spec_facts("name: thing\nversion: 1.2.3\n");
        assert_eq!(name.as_deref(), Some("thing"));
        assert_eq!(version.as_deref(), Some("1.2.3"));
    }

    #[test]
    fn collect_defs_reads_the_document_classification() {
        // Exact-case, indented, token-exact defines count;
        // %GLOBAL defines nothing (rpm rejects the
        // spelling), %definefoo invents nothing, and a
        // define spelled in changelog prose or a macro body
        // does not poison the real definition.
        let defs = collect_defs(
            "%GLOBAL scope evil\n%global scope openai\n  %define ver 1.2\n%definefoo bar baz\n%define body %{expand:\n%define ver 9.9\n}\n%changelog\n%define ver 8.8\n%global scope evil\n",
        );
        assert_eq!(defs.get("scope"), Some(&Some("openai".to_string())));
        assert_eq!(defs.get("ver"), Some(&Some("1.2".to_string())));
        assert!(!defs.contains_key("foo"));
        // Option-bearing and parametric spellings key the
        // defined name, never an option token.
        for line in [
            "%define -e scope openai",
            "%define -egscope openai",
            "%define-eg scope openai",
            "%define scope() openai",
        ] {
            let defs = collect_defs(&format!("{line}\n"));
            assert_eq!(
                defs.get("scope"),
                Some(&Some("openai".to_string())),
                "{line}"
            );
        }
        // The expansion consumer sees the same definitions,
        // and a %GLOBAL spelling expands nothing.
        let (_, _, _, src) = spec_facts(
            "Name: thing\n%global scope openai\nSource0: https://registry.npmjs.org/%{scope}/thing/-/thing.tgz\n",
        );
        assert_eq!(
            src.as_deref(),
            Some("https://registry.npmjs.org/openai/thing/-/thing.tgz")
        );
        let (_, _, _, src) = spec_facts(
            "Name: thing\n%GLOBAL scope openai\nSource0: https://registry.npmjs.org/%{scope}/thing/-/thing.tgz\n",
        );
        assert_eq!(
            src.as_deref(),
            Some("https://registry.npmjs.org/%{scope}/thing/-/thing.tgz")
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
        // `\%` escapes the percent for both spellings, as in
        // the shared span model: neither expands. An escaped
        // backslash leaves the percent live.
        assert_eq!(
            expand_macros("\\%{name} \\%name", &defs),
            "\\%{name} \\%name"
        );
        assert_eq!(
            expand_macros("\\\\%{name} \\\\%name", &defs),
            "\\\\thing \\\\thing"
        );
        // Non-ASCII survives the expansion.
        assert_eq!(
            expand_macros("https://example.com/café/%{name}.tar.gz", &defs),
            "https://example.com/café/thing.tar.gz"
        );
    }

    #[test]
    fn expand_macros_reads_nested_and_quoted_macro_spans_whole() {
        let mut defs = std::collections::HashMap::new();
        defs.insert("scope".to_string(), Some("openai".to_string()));
        // An optional nested macro is removed whole, and a
        // balanced quoted closer ends nothing early.
        assert_eq!(
            expand_macros("https://example.com/%{?missing:%{scope}}/thing", &defs),
            "https://example.com//thing"
        );
        assert_eq!(
            expand_macros("https://example.com/%{expand:'}'}/%{scope}", &defs),
            "https://example.com/%{expand:'}'}/openai"
        );
        // Adjacent references expand one span at a time.
        assert_eq!(
            expand_macros(&"%{scope}".repeat(200), &defs),
            "openai".repeat(200)
        );
        // Unterminated references stay literal, one scan
        // per pass however many nest.
        let unterminated = "%{scope".repeat(200);
        assert_eq!(expand_macros(&unterminated, &defs), unterminated);
    }

    #[test]
    fn expand_macros_negated_conditional_spellings_stay_literal() {
        // The negated conditional reads in either marker
        // order (`%{!?name:...}`, `%{?!name:...}`) and the
        // bare forms beside it: this reader expands neither,
        // so both spellings stay literal instead of the
        // `?!` order reading as the defined-conditional and
        // vanishing from a declaration value.
        let mut defs = std::collections::HashMap::new();
        defs.insert("flavor".to_string(), Some("mint".to_string()));
        for value in [
            "demo%{!?flavor:-plain}.tar.gz",
            "demo%{?!flavor:-plain}.tar.gz",
            "demo%{!?missing:-plain}.tar.gz",
            "demo%{?!missing:-plain}.tar.gz",
            "demo%{!?flavor}.tar.gz",
            "demo%{?!flavor}.tar.gz",
        ] {
            assert_eq!(expand_macros(value, &defs), value, "{value}");
        }
    }

    #[test]
    fn expand_macros_inexact_span_stays_literal() {
        // Repeated reactive quotes exhaust the quote
        // budget; the inexact span and the macro after it
        // stay literal instead of expanding by the
        // fallback boundary.
        let mut defs = std::collections::HashMap::new();
        defs.insert("scope".to_string(), Some("openai".to_string()));
        let repeated = "'{'".repeat(100);
        let value = format!("%{{expand:{repeated}'}} ; echo '}}/%{{scope}}");
        assert_eq!(expand_macros(&value, &defs), value);
        // A definition past an inexact macro body is not
        // collected.
        let text = format!(
            "%define before kept\n%{{expand:{repeated}'}} ; echo '\n}}\n%define after dropped\n"
        );
        let defs = collect_defs(&text);
        assert_eq!(
            defs.get("before"),
            Some(&Some("kept".to_string())),
            "{defs:?}"
        );
        assert!(!defs.contains_key("after"), "{defs:?}");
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
    fn detect_source_reads_a_lowercase_url_tag() {
        // The regressed case: a `Url:` spec with a bare Source0:
        // and no `_service` SCM names its upstream only through
        // the URL, so the case-insensitive URL read must find it.
        let spec = "Name: thing\nVersion: 1.2.3\nUrl: https://github.com/someone/thing\nSource0: thing-%{version}.tar.gz\n";
        let found = detect_source(spec, None).expect("a source");
        assert_eq!(found.kind, UpstreamKind::GitHub);
        assert_eq!(found.name, "thing");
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
}
