use super::ActionShape;
use super::HistoryEntry;
use super::NamedRole;
use super::RevisionRange;
use super::RevisionSpec;
use super::build::xml_attr;
use crate::debug::format_body_preview;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::http::is_loopback_url;
use crate::obs_name::valid_obs_name;
use crate::url::UrlBuilder;
use crate::url::is_bare_authority;
use crate::url::lowercase_scheme;
use crate::url::normalize_authority;
use crate::xml::find_attr_raw;
use crate::xml::find_tag_end;
use crate::xml::skip_xml_prolog;
use crate::xml::xml_attr_blank;
use crate::xml::xml_attr_names;
use crate::xml::xml_content_blank;
use crate::xml::xml_descendant_spans;
use crate::xml::xml_element_span;
use crate::xml::xml_unescape;

/// The OBS API base (production).
pub const OBS_API_BASE: &str = "https://api.opensuse.org";

/// The Factory project: the devel lookup starts here.
pub const FACTORY_PROJECT: &str = "openSUSE:Factory";

/// The still-supported products a package version is checked across
/// before judging a CVE or an update: Factory, the Leap releases,
/// the SLE Backports codestreams (including the SLE-15-SP7
/// `:Update` maintenance project), and SLFO. The members move as products GA
/// and EOL; a product that stops being supported leaves this list
/// instead of gaining an exception at the call site.
pub const SUPPORTED_PRODUCTS: &[&str] = &[
    "openSUSE:Factory",
    "openSUSE:Leap:16.0",
    "openSUSE:Leap:16.1",
    "openSUSE:Backports:SLE-16.0",
    "openSUSE:Backports:SLE-16.1",
    "openSUSE:Backports:SLE-15-SP7",
    "openSUSE:Backports:SLE-15-SP7:Update",
    "SUSE:SLFO:1.2",
    "SUSE:SLFO:1.3",
];

/// Map a permission-denied error from a maintenance branch or a
/// maintenance-incident filing to an error naming the `:Update`
/// fallback route: branch the package from the `:Update` project
/// instead. The kind stays `AuthFailed` and the original context
/// (the URL and status) is kept, so the failure stays diagnosable;
/// only the fallback route is added. Any other error passes through
/// unchanged: only a permission denial has a `:Update` route to name.
/// An ambiguous mutation error passes through too, whatever its
/// kind: it may already have applied, so it is not a definitive
/// denial and the fallback route must not invite a blind retry —
/// its may-have-applied signal and status ride unchanged.
pub(crate) fn map_maintenance_permission_denied(err: GeectlError, action: &str) -> GeectlError {
    if err.kind() != ErrorKind::AuthFailed || err.may_have_applied() || err.creation_proven() {
        return err;
    }
    let mut message = format!("permission denied {action}");
    if !err.context.is_empty() {
        message.push_str(&format!(" ({})", err.context));
    }
    message.push_str("; branch the package from the :Update project instead");
    err.with_context(message)
}

/// True when `name` is an OBS attribute name in `NAMESPACE:NAME`
/// shape: exactly one colon, both sides non-empty. The server's
/// shape check is only "exactly two parts when split on the colon"
/// (the branch command's update project attribute, refused with an
/// ArgumentError otherwise), so an empty namespace passes there and
/// geectl rejects it deliberately; the maintained attribute is only
/// looked up by name (`AttribType.find_by_name!`, `RecordNotFound`
/// when absent), so the same shape check there is client-side
/// strictness, not a server rule.
pub fn valid_attribute_name(name: &str) -> bool {
    let Some((namespace, attr)) = name.split_once(':') else {
        return false;
    };
    !namespace.is_empty() && !attr.is_empty() && !attr.contains(':')
}

/// True when `name` is a valid OBS source filename for upload.
/// Mirrors the server's rule (`PackageService::FileVerifier#file_name_invalid?`:
/// `^[^./][^/]+$` — first character not `.` or `/`, no `/` anywhere;
/// the `+` needs at least one more character, so a one-character name
/// is invalid and the minimum length is two), plus the names the
/// routes reserve: `_meta` (the package-meta route, not a file) and
/// `_attribute` (rejected by `Package.verify_file!`), and the build
/// routes' leaves (`_log`, `_status`, `_buildinfo`, `_history`,
/// `_jobstatus`, `_jobhistory`) — under `/build/.../<package>/` those
/// address the log, status, buildinfo, history, job-status, and
/// job-history routes, not a
/// file, so a download by one of those names would return route
/// output as if it were a file. Anything else is rejected rather
/// than quoted into a URL, where a `/` would rewrite the request.
pub fn valid_obs_filename(name: &str) -> bool {
    name.chars().count() >= 2
        && !name.starts_with('.')
        && !name.contains('/')
        && name != "_meta"
        && name != "_attribute"
        && name != "_log"
        && name != "_status"
        && name != "_buildinfo"
        && name != "_history"
        && name != "_jobstatus"
        && name != "_jobhistory"
}

/// True when `name` is a deletable OBS source filename. Unlike
/// [`valid_obs_filename`] — the upload rule, which the server
/// applies only on upload — a delete accepts any name the server
/// already holds: only an empty name, a `/` (which would rewrite
/// the request), and `.`/`..` are rejected. One-character names
/// (`a`) and dotfiles (`.gitignore`) delete fine; `build_url`
/// percent-encodes each segment, so traversal stays blocked.
pub fn valid_obs_filename_for_delete(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && name != "." && name != ".."
}

/// Split a `project/package` path on `/`, dropping empty segments:
/// a leading, trailing, or doubled slash contributes no segment, so
/// `"//"` and `"/////////"` split to nothing and `"a//b"` to
/// `["a", "b"]`. The segments are returned verbatim (no trimming);
/// callers validate them as OBS names.
pub fn split_slash_segments(s: &str) -> Vec<String> {
    s.split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| segment.to_string())
        .collect()
}

/// Split a `project/package` path into its two parts. Exactly two
/// non-empty segments, or an error: a bare project, a bare package,
/// or more than one slash is not a project/package pair.
pub fn parse_project_package(s: &str) -> Result<(String, String), GeectlError> {
    let segments = split_slash_segments(s);
    if segments.len() != 2 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("expected a project/package path, got {s:?}"),
        ));
    }
    Ok((segments[0].clone(), segments[1].clone()))
}

/// The `commit:` line of a `_scmsync.obsinfo` body (`key: value`
/// lines): the commit the OBS side synced the git-backed package
/// to. `None` when the body carries no commit. The parse rules the
/// commit path's sync poll and the filing-path freshness check
/// share, adopted from osc's `test_scmsync_obsinfo.py`.
pub(crate) fn parse_obsinfo_commit(body: &str) -> Option<String> {
    body.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim() == "commit" {
            Some(value.trim().to_string())
        } else {
            None
        }
    })
}

/// The scmsync URL from a `_scmsync.obsinfo` body (`key: value`
/// lines): `url#revision` when the body carries both a non-empty
/// `url` and a non-empty `revision`. `None` otherwise. The parse
/// rules the `commit:` reader shares, adopted from osc's
/// `test_scmsync_obsinfo.py` — including first-wins on a
/// duplicated key, even when the first value is empty. A Factory
/// package carries no `<scmsync>` in meta, so this is the
/// fallback that detects it as git-backed.
pub(crate) fn parse_obsinfo_scmsync(body: &str) -> Option<String> {
    let mut url = None;
    let mut revision = None;
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        // First wins, like the `commit:` reader: a duplicated key
        // keeps its first value.
        match key.trim() {
            "url" if url.is_none() => url = Some(value.trim().to_string()),
            "revision" if revision.is_none() => revision = Some(value.trim().to_string()),
            _ => {}
        }
    }
    match (url, revision) {
        (Some(url), Some(revision)) if !url.is_empty() && !revision.is_empty() => {
            Some(format!("{url}#{revision}"))
        }
        _ => None,
    }
}

/// The `trackingbranch:` line of a `_scmsync.obsinfo` body (`key:
/// value` lines): the branch the OBS side tracks the git-backed
/// package on. `None` when the body carries no non-empty
/// trackingbranch. The parse rules the `commit:` reader shares,
/// adopted from osc's `test_scmsync_obsinfo.py` — including
/// first-wins on a duplicated key, even when the first value is
/// empty.
pub(crate) fn parse_obsinfo_tracking_branch(body: &str) -> Option<String> {
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "trackingbranch" {
            let value = value.trim();
            return if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            };
        }
    }
    None
}

/// The `revision:` line of a `_scmsync.obsinfo` body (`key:
/// value` lines): the revision the OBS side synced — a branch name
/// for a plain `url#branch` scmsync, a full commit SHA when the
/// scmsync pins a revision (the SLFO shape, where `trackingbranch:`
/// names the branch it tracks). `None` when the body carries no
/// non-empty revision. The parse rules the `commit:` reader shares,
/// adopted from osc's `test_scmsync_obsinfo.py` — including
/// first-wins on a duplicated key, even when the first value is
/// empty.
pub(crate) fn parse_obsinfo_revision(body: &str) -> Option<String> {
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "revision" {
            let value = value.trim();
            return if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            };
        }
    }
    None
}

/// The `projectscmsync:` line of a `_scmsync.obsinfo` body (`key:
/// value` lines): the repo the package's project syncs from, when
/// the project syncs from one repo. `None` when the body carries
/// no non-empty `projectscmsync`. The parse rules the `commit:`
/// reader shares, adopted from osc's `test_scmsync_obsinfo.py` —
/// including first-wins on a duplicated key, even when the first
/// value is empty.
pub(crate) fn parse_obsinfo_project_scmsync(body: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "projectscmsync" && found.is_none() {
            found = Some(value.trim().to_string());
        }
    }
    match found {
        Some(value) if !value.is_empty() => Some(value),
        _ => None,
    }
}
/// Validate an OBS API base URL. It must be a bare `https://` URL
/// (scheme plus authority, no path, query, fragment, or userinfo)
/// with a host (the production API), or a bare `http://` URL on a
/// loopback host (a test instance only). Anything else is refused at
/// construction, not at the first request. A trailing slash is
/// stripped, not a path.
pub(crate) fn validate_base(base: &str) -> Result<(), GeectlError> {
    // A base is scheme plus authority only: anything after the
    // authority would be string-concatenated into every OBS URL (see
    // `build_url`), so a base such as `https://api.opensuse.org/evil`
    // would rewrite them all. The live harness enforces the same
    // bare shape for its base URL.
    // Schemes are case-insensitive: validate the lowercased
    // spelling, the one `normalize_base` stores.
    let base = lowercase_scheme(base.trim_end_matches('/'));
    if let Some(authority) = base.strip_prefix("https://") {
        if !is_bare_authority(authority) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "OBS base URL must be a bare https:// URL (scheme + host, no path, query, fragment, or userinfo)",
            ));
        }
        // Reuse the production builder's validation (https + host).
        UrlBuilder::new(&base).map(|_| ())
    } else if let Some(authority) = base.strip_prefix("http://") {
        if !is_bare_authority(authority) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "OBS base URL must be a bare http:// URL (scheme + host, no path, query, fragment, or userinfo)",
            ));
        }
        if is_loopback_url(&base) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "an http:// OBS base must be a loopback URL (a test instance only)",
            ))
        }
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "OBS base URL must be https:// (or http:// loopback for a test instance)",
        ))
    }
}

/// Whether `base` names the production OBS API (`OBS_API_BASE`):
/// the scheme and host compare case-insensitively and the
/// scheme's default port is ignored, so a non-canonical but
/// equivalent spelling (`https://API.OPENSUSE.ORG`,
/// `https://api.opensuse.org:443`) is the production instance,
/// not a foreign one — the exact-string guard read those
/// spellings as foreign and answered an empty index for the
/// real Factory. Any other host, a non-default port, or a
/// non-https scheme never matches. The authority is normalized
/// the same way the scmsync host check does (see
/// [`normalize_authority`]).
pub(crate) fn is_production_obs_base(base: &str) -> bool {
    let base = base.trim_end_matches('/');
    let Some((scheme, authority)) = base.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    // A base is a host, not a path: anything after the first `/`
    // is not part of the authority.
    let authority = match authority.split_once('/') {
        Some((host, _)) => host,
        None => authority,
    };
    let default_authority = OBS_API_BASE
        .strip_prefix("https://")
        .unwrap_or(OBS_API_BASE);
    normalize_authority(authority, "https")
        .eq_ignore_ascii_case(&normalize_authority(default_authority, "https"))
}

/// Extract the `matches` count from an OBS search response
/// (`<collection matches="N">...</collection>`). None when the
/// response does not carry a count.
/// Whether a start-tag string carries a duplicate attribute name.
/// The search response is parsed from tag strings, so a duplicate
/// must be refused here rather than read first-wins.
pub(crate) fn tag_has_duplicate_attr(element: &str) -> bool {
    let mut rest = element.trim_start_matches('<');
    // Skip the tag name.
    rest = rest.trim_start_matches(|c: char| !c.is_whitespace() && c != '/' && c != '>');
    let mut seen: Vec<&str> = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() || rest.starts_with('>') {
            return false;
        }
        if let Some(after_slash) = rest.strip_prefix('/') {
            // Only `/>` ends the tag. A bare `/` before another
            // attribute (`name="a"/name="b"`) is malformed markup
            // whose attributes still count: stopping here would
            // let the duplicate read first-wins.
            let after_slash = after_slash.trim_start();
            if after_slash.is_empty() || after_slash.starts_with('>') {
                return false;
            }
            rest = after_slash;
        }
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '=' || c == '/' || c == '>')
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        if name.is_empty() {
            return true;
        }
        if seen.contains(&name) {
            return true;
        }
        seen.push(name);
        rest = rest[name_end..].trim_start();
        // A bare or unquoted attribute is malformed markup: it
        // must not read as an absent attribute.
        let Some(after_eq) = rest.strip_prefix('=') else {
            return true;
        };
        rest = after_eq.trim_start();
        let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            return true;
        };
        let Some(end) = rest[1..].find(quote) else {
            return true;
        };
        rest = &rest[end + 2..];
    }
}

/// Resolve one XML general reference (`amp`, `#115`, `#x62`) to
/// its text. An unknown or invalid reference is malformed
/// metadata, never silently dropped text.
pub(crate) fn resolve_general_ref(name: &str) -> Option<String> {
    let resolved = match name {
        "amp" => "&".to_string(),
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "quot" => "\"".to_string(),
        "apos" => "'".to_string(),
        _ => {
            let code = match name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => name.strip_prefix('#')?.parse::<u32>().ok()?,
            };
            if !valid_xml_char(code) {
                return None;
            }
            char::from_u32(code)?.to_string()
        }
    };
    Some(resolved)
}

/// Whether a code point is a valid XML 1.0 character.
pub(crate) fn valid_xml_char(code: u32) -> bool {
    matches!(code, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF)
}

/// Whether every `&` in a raw attribute value starts a resolvable
/// entity or character reference. An unknown reference must not
/// pass through unescaping as fabricated text.
pub(crate) fn valid_entity_refs(value: &str) -> bool {
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        let after = &rest[at + 1..];
        let Some(end) = after.find(';') else {
            return false;
        };
        if resolve_general_ref(&after[..end]).is_none() {
            return false;
        }
        rest = &after[end + 1..];
    }
    true
}

pub(crate) fn parse_search_matches(body: &str) -> Option<u32> {
    let raw = quoted_attr_value(collection_opening_tag(body)?, "matches")?;
    if !valid_entity_refs(&raw) {
        return None;
    }
    xml_unescape(&raw).trim().parse::<u32>().ok()
}

/// The opening `<collection ...>` tag of a search response,
/// found outside comments, CDATA sections, processing
/// instructions, and DOCTYPEs: a `<collection>` mentioned in a
/// comment is not the envelope, and its `matches` must not answer
/// for the document. None when the first real element is not a
/// collection.
pub(crate) fn collection_opening_tag(body: &str) -> Option<&str> {
    let mut rest = body;
    loop {
        let at = rest.find('<')?;
        rest = &rest[at..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            rest = &comment[comment.find("-->")? + 3..];
        } else if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            rest = &cdata[cdata.find("]]>")? + 3..];
        } else if let Some(pi) = rest.strip_prefix("<?") {
            rest = &pi[pi.find("?>")? + 2..];
        } else if rest.starts_with("<!") {
            // DOCTYPE or another declaration: skip to its `>`,
            // respecting an internal subset in brackets and
            // quoted text.
            let mut depth = 0usize;
            let mut quote: Option<char> = None;
            let mut end = None;
            for (at, ch) in rest.char_indices() {
                match quote {
                    Some(q) if ch == q => quote = None,
                    Some(_) => {}
                    None if ch == '"' || ch == '\'' => quote = Some(ch),
                    None if ch == '[' => depth += 1,
                    None if ch == ']' => depth = depth.saturating_sub(1),
                    None if ch == '>' && depth == 0 => {
                        end = Some(at);
                        break;
                    }
                    None => {}
                }
            }
            rest = &rest[end? + 1..];
        } else {
            break;
        }
    }
    let after_name = rest.strip_prefix("<collection")?;
    let first = after_name.chars().next()?;
    if !(first.is_whitespace() || first == '/' || first == '>') {
        return None;
    }
    let end = find_tag_end(rest)?;
    Some(&rest[..=end])
}

/// Whether the `<collection>` opening tag carries a duplicate
/// attribute, which would read first-wins and could prove absence
/// from a malformed document. A missing envelope also reads as
/// duplicate: the response is refused either way.
/// The body with XML comments removed, quote-aware so a comment
/// opener inside an attribute value survives. Hand scanners that
/// search for element tags must not read commented markup as
/// real rows. An unterminated comment removes the rest: the
/// document is malformed and the caller's count checks refuse it.
pub(crate) fn strip_xml_comments(body: &str) -> std::borrow::Cow<'_, str> {
    if !body.contains("<!--") && !body.contains("<![CDATA[") && !body.contains("<?") {
        return std::borrow::Cow::Borrowed(body);
    }
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    loop {
        // Find a comment or CDATA opener outside a tag's quoted
        // attribute values. Quotes in text content do not count.
        let mut in_tag = false;
        let mut quote: Option<char> = None;
        let mut at = None;
        for (i, ch) in rest.char_indices() {
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) => {}
                None if in_tag && (ch == '"' || ch == '\'') => quote = Some(ch),
                None if ch == '<' && rest[i..].starts_with("<!--") => {
                    at = Some((i, "-->"));
                    break;
                }
                None if ch == '<' && rest[i..].starts_with("<![CDATA[") => {
                    at = Some((i, "]]>"));
                    break;
                }
                None if ch == '<' && rest[i..].starts_with("<?") => {
                    at = Some((i, "?>"));
                    break;
                }
                None if ch == '<' => in_tag = true,
                None if ch == '>' => in_tag = false,
                None => {}
            }
        }
        let Some((at, terminator)) = at else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..at]);
        let opener = match terminator {
            "-->" => 4,
            "]]>" => 9,
            _ => 2,
        };
        let content = &rest[at + opener..];
        match content.find(terminator) {
            Some(end) => {
                if terminator == "]]>" {
                    // CDATA is text: keep it, escaped, so markup
                    // inside cannot fabricate rows and legitimate
                    // title/description text survives.
                    for ch in content[..end].chars() {
                        match ch {
                            '&' => out.push_str("&amp;"),
                            '<' => out.push_str("&lt;"),
                            '>' => out.push_str("&gt;"),
                            _ => out.push(ch),
                        }
                    }
                }
                rest = &content[end + terminator.len()..];
            }
            None => break,
        }
    }
    std::borrow::Cow::Owned(out)
}

pub(crate) fn collection_has_duplicate_attr(body: &str) -> bool {
    match collection_opening_tag(body) {
        Some(tag) => tag_has_duplicate_attr(tag),
        None => true,
    }
}

/// The value of attribute `name` in `element` (the text between a
/// tag name and its `>`), in either quote style: `name="v"` or
/// `name='v'`. None when the attribute is absent or unterminated.
/// The attribute name must stand on its own — `subproject="..."` must
/// not match `project=` — so the character before `name` has to be
/// whitespace. The scan is quote-aware: a `name=` inside an earlier
/// attribute's value must not match. Whitespace around `=` is
/// allowed: `name = "v"` is the same attribute. A malformed
/// occurrence (an unquoted value, or a value whose closing quote
/// never comes) does not stop the scan: the server never emits one,
/// but a later well-formed occurrence still carries the value.
pub(crate) fn quoted_attr_value(element: &str, name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let bytes = element.as_bytes();
    let first = name.as_bytes()[0];
    let mut in_quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == first
            && element[i..].starts_with(name)
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            // The name must be followed by `=`, with optional
            // whitespace around it.
            let mut j = i + name.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j];
                    let after = &element[j + 1..];
                    match after.find(quote as char) {
                        Some(close) => return Some(after[..close].to_string()),
                        // Unterminated: resume just past the opening
                        // quote, so a later well-formed occurrence
                        // still carries the value.
                        None => {
                            i = j + 1;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// The numeric `id` attribute of a `<request ...>` opening tag's
/// text (the text between `<request` and `>`), read order-tolerantly:
/// the attribute may sit anywhere in the tag, in either quote style.
/// None when the tag carries no numeric id. The attribute name must
/// stand on its own — `valid="..."` or `grid="..."` must not match —
/// so the character before `id=` has to be whitespace.
fn request_tag_id(element: &str) -> Option<String> {
    // A malformed occurrence (unquoted, unterminated, non-numeric)
    // does not stop the scan: a later well-formed occurrence still
    // carries the id. Spaced `id = "1"`, entity, and padded forms
    // are the same id.
    let mut rest = element;
    while let Some(pos) = rest.find("id") {
        if pos > 0 && !rest.as_bytes()[pos - 1].is_ascii_whitespace() {
            rest = &rest[pos + 2..];
            continue;
        }
        let after_name = rest[pos + 2..].trim_start();
        let Some(after_eq) = after_name.strip_prefix('=') else {
            rest = &rest[pos + 2..];
            continue;
        };
        let after_eq = after_eq.trim_start();
        let Some(quote) = after_eq
            .chars()
            .next()
            .filter(|ch| *ch == '"' || *ch == '\'')
        else {
            rest = after_eq;
            continue;
        };
        let Some(close) = after_eq[1..].find(quote) else {
            rest = &after_eq[1..];
            continue;
        };
        let raw = &after_eq[1..1 + close];
        if valid_entity_refs(raw) {
            let id = xml_unescape(raw).trim().to_string();
            if !id.is_empty() && id.chars().all(|ch| ch.is_ascii_digit()) {
                return Some(id);
            }
        }
        rest = &after_eq[1 + close + 1..];
    }
    None
}

/// Extract the request id and creator from an OBS create-request
/// response (`<request id="1234567" creator="alice" ...>`). Both are
/// read from inside the request tag, so the attribute order does not
/// matter and either quote style works. None when the response
/// carries no numeric id or no creator: a create response names
/// both, so either missing is a server shape change, not a filing
/// to proceed with. The creator is the authenticated filer — the
/// identity a token filing otherwise cannot name — so the
/// maintenance sweep can classify a concurrent filing's owner
/// without a username.
pub(crate) fn parse_created_request(body: &str) -> Option<(String, String)> {
    let stripped = strip_xml_comments(body);
    let body = &*stripped;
    let mut rest = body;
    while let Some(pos) = rest.find("<request") {
        let after_tag = &rest[pos + "<request".len()..];
        // The tag name must end here: `<requests>` is not a request
        // element. The next character is whitespace, `/`, or `>`.
        let first = after_tag.chars().next()?;
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        let end = find_tag_end(after_tag)?;
        let tag = &after_tag[..end];
        if tag_has_duplicate_attr(&format!("<request{tag}>")) {
            return None;
        }
        let id = request_tag_id(tag)?;
        let creator = tag_attr(tag, "creator")?;
        if creator.is_empty() || !valid_entity_refs(&creator) {
            return None;
        }
        return Some((id, xml_unescape(&creator).trim().to_string()));
    }
    None
}

/// Extract every request id from an OBS search response
/// (`<collection matches="N"><request id="N"/>...</collection>`).
/// None when the response is not a collection at all (no
/// `<collection` tag), when the collection carries no `matches`
/// count, when any request tag carries no numeric id, or when the
/// count says there are requests but none parsed: an unexpected
/// response is an error, never an empty list. An empty collection
/// (with its count) reads as an empty list. A non-numeric id anywhere
/// in the collection is also unexpected: dropping it silently could
/// hide a request that blocks a delete. The ids are the returned
/// page: every caller searches unpaged (no limit/offset), so the
/// parsed rows must be exactly the advertised total — a truncated
/// or contradictory page cannot prove the absence of a blocking
/// request. The id is read
/// from inside each request tag, so the attribute order does not
/// matter and either quote style works.
pub(crate) fn parse_request_ids(body: &str) -> Option<Vec<String>> {
    let stripped = strip_xml_comments(body);
    let body = &*stripped;
    if collection_has_duplicate_attr(body) {
        return None;
    }
    let matches = parse_search_matches(body)?;
    let mut ids = Vec::new();
    let mut rest = body;
    while let Some(pos) = rest.find("<request") {
        let after_tag = &rest[pos + "<request".len()..];
        // The tag name must end here: `<requests>` is not a request
        // element. The next character is whitespace, `/`, or `>`.
        let first = after_tag.chars().next()?;
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        // The tag ends at the first `>` outside a quoted value: an
        // unterminated request tag
        // is a malformed collection, not a skippable element.
        let end = find_tag_end(after_tag)?;
        if tag_has_duplicate_attr(&format!("<request{}>", &after_tag[..end])) {
            return None;
        }
        let id = request_tag_id(&after_tag[..end])?;
        ids.push(id);
        rest = &after_tag[end..];
    }
    // The count says there are requests but none parsed: the server
    // changed shape underneath us, and an empty list here would let
    // the filing dedup pass and the delete pre-check proceed.
    if ids.len() != matches as usize {
        return None;
    }
    Some(ids)
}

/// The ids of the open SUBMIT requests in an OBS search response
/// (`<collection matches="N">` of full `<request>` elements): a
/// request counts only when one of its `<action>` elements has
/// `type="submit"`. The search engine does whitelist `action/@type`,
/// so the type filter could live in the match — it lives here
/// instead, on the response the server actually returns, as
/// defence-in-depth. The search match still
/// narrows to the package and the open states; this only drops the
/// non-submit requests it also returns. A request element is kept
/// only when its own block contains a submit action; a self-closing
/// request tag carries no action and never counts. None when the
/// response is not a collection at all, has no matches count, when
/// any request tag carries no numeric id, or when the count says
/// there are requests but none parsed — same fail-closed discipline
/// as [`parse_request_ids`]. A collection whose requests are all
/// non-submit reads as an empty list, not an error: that is the
/// answer "no open submit request".
pub(crate) fn parse_submit_request_ids(body: &str) -> Option<Vec<String>> {
    parse_request_ids_for_action(body, "submit", ActionShape::Any, None)
}

/// The ids of the submit requests in a search-response collection
/// created by `creator` for one forward hop — one action whose
/// `<source>` names `source_project`/`source_package` and whose
/// `<target>` names `target_project`/`target_package`. The
/// hop-scoped form of [`parse_submit_request_ids`]:
/// the search already scopes to one action, and the parser
/// re-checks it here, so a multi-action request that spreads the
/// hop across actions never counts. A request carrying no
/// `creator` attribute cannot be attributed to anyone, so it is
/// not a match.
pub(crate) fn parse_submit_request_ids_for_forward_hop(
    body: &str,
    creator: &str,
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_package: &str,
) -> Option<Vec<String>> {
    parse_request_ids_for_action(
        body,
        "submit",
        ActionShape::SubmitHop {
            source_project,
            source_package,
            target_project,
            target_package,
        },
        Some(creator),
    )
}

/// The ids in a search-response collection whose action is of type
/// `action_type` and matches `shape`, each with the creator the
/// request tag names (`None` when the tag carries none): the open
/// list and the ownership partition from one response, so a caller
/// that needs both never compares two reads — an incident that
/// closes between them would read as foreign in the difference.
/// The search already filters on the type server-side; the parser
/// re-checks it here, so a misshapen response cannot let a
/// wrong-type id through to the caller — and it applies the shape
/// where the search cannot. None when the body is not a collection
/// at all, or when the count says there are requests but none parsed
/// at all — the server changed shape underneath us, and an empty
/// list there would read as no request blocking the filing. A
/// collection of only other action types reads as an empty list,
/// not None.
pub(crate) fn parse_request_ids_with_creators(
    body: &str,
    action_type: &str,
    shape: ActionShape<'_>,
) -> Option<Vec<(String, Option<String>)>> {
    let stripped = strip_xml_comments(body);
    let body = &*stripped;
    if collection_has_duplicate_attr(body) {
        return None;
    }
    let matches = parse_search_matches(body)?;
    let mut ids = Vec::new();
    let mut parsed = 0usize;
    let mut rest = body;
    while let Some(pos) = rest.find("<request") {
        let after_tag = &rest[pos + "<request".len()..];
        // The tag name must end here: `<requests>` is not a request
        // element. The next character is whitespace, `/`, or `>`.
        let first = after_tag.chars().next()?;
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        // The tag ends at the first `>` outside a quoted value: an
        // unterminated request tag
        // is a malformed collection, not a skippable element.
        let end = find_tag_end(after_tag)?;
        let tag = &after_tag[..end];
        if tag_has_duplicate_attr(&format!("<request{tag}>")) {
            return None;
        }
        let id = request_tag_id(tag)?;
        parsed += 1;
        if tag.trim_end().ends_with('/') {
            // Self-closing: no children, so no action.
            rest = &after_tag[end..];
            continue;
        }
        let inner = &after_tag[end + 1..];
        let close = inner.find("</request>")?;
        // A truncated action block is a malformed response, not a
        // match: the parse fails so the caller reports a server
        // error instead of treating the request as blocking.
        if request_block_matches_action(&inner[..close], action_type, shape)? {
            let creator = tag_attr(tag, "creator");
            if creator
                .as_deref()
                .is_some_and(|value| !valid_entity_refs(value))
            {
                return None;
            }
            ids.push((
                id,
                creator.map(|value| xml_unescape(&value).trim().to_string()),
            ));
        }
        rest = &inner[close + "</request>".len()..];
    }
    if parsed != matches as usize {
        return None;
    }
    Some(ids)
}

/// The ids of the requests in a search-response collection whose
/// action is of type `action_type` (state is whatever the search
/// matched) and matches `shape`. The search already filters on the
/// type server-side; the parser re-checks it here, so a misshapen
/// response cannot let a wrong-type id through to the caller — and it
/// applies the shape where the search cannot. A `creator` filter
/// narrows to requests created by that user, read from the request
/// tag's `creator` attribute; None keeps every creator. None when
/// the body is not a collection at all, or when the count says there
/// are requests but none parsed at all — the server changed shape
/// underneath us, and an empty list there would read as no request
/// blocking the filing. A collection of only other action types reads as an empty
/// list, not None.
pub(crate) fn parse_request_ids_for_action(
    body: &str,
    action_type: &str,
    shape: ActionShape<'_>,
    creator: Option<&str>,
) -> Option<Vec<String>> {
    // A creator filter narrows to requests created by that user:
    // the attribute is read from the request tag itself, so a
    // request carrying no creator cannot be attributed and never
    // matches.
    parse_request_ids_with_creators(body, action_type, shape).map(|pairs| {
        pairs
            .into_iter()
            .filter(|(_, request_creator)| {
                creator.is_none_or(|creator| request_creator.as_deref() == Some(creator))
            })
            .map(|(id, _)| id)
            .collect()
    })
}

/// The target package of the first action in `block` whose type is
/// `action_type` and which matches `shape` — the family member a
/// dedup refusal names, so the message says which open release
/// blocks the filing instead of repeating the filing target. None
/// when no action matches, the matching action carries no target
/// package, or the block truncates: the scan order is the same as
/// [`request_block_matches_action`], so both see the same first
/// match, and the caller checks the match there first — a truncated
/// block fails closed there, never silently here.
pub(crate) fn matching_action_target_package(
    block: &str,
    action_type: &str,
    shape: ActionShape<'_>,
) -> Option<String> {
    let mut rest = block;
    while let Some(pos) = rest.find("<action") {
        let after_tag = &rest[pos + "<action".len()..];
        let Some(first) = after_tag.chars().next() else {
            // The block ends mid-tag: truncated.
            return None;
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        let Some(end) = find_tag_end(after_tag) else {
            // An action tag with no closing `>` is truncated.
            return None;
        };
        let tag = &after_tag[..end];
        if tag_has_duplicate_attr(&format!("<action{tag}>")) {
            return None;
        }
        if tag_attr(tag, "type").is_some_and(|value| !valid_entity_refs(&value)) {
            return None;
        }
        let action_type_value = action_tag_type(tag);
        if action_type_value.as_deref() == Some(action_type) {
            if tag.trim_end().ends_with('/') {
                // Self-closing: no children, so no target.
                if shape.matches_action(None)? {
                    return None;
                }
            } else {
                let inner = &after_tag[end + 1..];
                let Some(close) = inner.find("</action>") else {
                    // A type-matching action without a close tag is
                    // truncated.
                    return None;
                };
                // No shadowing: `rest` advances past this action on
                // the uncut `inner`, the way
                // `request_block_matches_action` does — shadowing
                // `inner` to `&inner[..close]` first would slice
                // past its end below.
                if shape.matches_action(Some(&inner[..close]))? {
                    return find_element_tag(&inner[..close], "target")
                        .and_then(|tag| tag_attr(tag, "package"));
                }
                rest = &inner[close + "</action>".len()..];
                continue;
            }
        }
        rest = &after_tag[end..];
    }
    None
}

/// The ids in a search-response collection whose action is of type
/// `action_type` and matches `shape`, each with the target package
/// of the action that matched (`None` when the matching action
/// carries none): the same parse as
/// [`parse_request_ids_with_creators`], carrying the member a dedup
/// refusal names. None on the same malformed responses.
pub(crate) fn parse_request_ids_with_targets(
    body: &str,
    action_type: &str,
    shape: ActionShape<'_>,
) -> Option<Vec<(String, Option<String>)>> {
    let stripped = strip_xml_comments(body);
    let body = &*stripped;
    if collection_has_duplicate_attr(body) {
        return None;
    }
    let matches = parse_search_matches(body)?;
    let mut ids = Vec::new();
    let mut parsed = 0usize;
    let mut rest = body;
    while let Some(pos) = rest.find("<request") {
        let after_tag = &rest[pos + "<request".len()..];
        // The tag name must end here: `<requests>` is not a request
        // element. The next character is whitespace, `/`, or `>`.
        let first = after_tag.chars().next()?;
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        // The tag ends at the first `>` outside a quoted value: an
        // unterminated request tag
        // is a malformed collection, not a skippable element.
        let end = find_tag_end(after_tag)?;
        let tag = &after_tag[..end];
        if tag_has_duplicate_attr(&format!("<request{tag}>")) {
            return None;
        }
        let id = request_tag_id(tag)?;
        parsed += 1;
        if tag.trim_end().ends_with('/') {
            // Self-closing: no children, so no action.
            rest = &after_tag[end..];
            continue;
        }
        let inner = &after_tag[end + 1..];
        let close = inner.find("</request>")?;
        // A truncated action block is a malformed response, not a
        // match: the parse fails so the caller reports a server
        // error instead of treating the request as blocking.
        if request_block_matches_action(&inner[..close], action_type, shape)? {
            let target = matching_action_target_package(&inner[..close], action_type, shape);
            ids.push((id, target));
        }
        rest = &inner[close + "</request>".len()..];
    }
    if parsed != matches as usize {
        return None;
    }
    Some(ids)
}

/// True when a `<request>` element's inner XML contains an `<action>`
/// element whose `type` attribute is `action_type` and which matches
/// `shape`. The `type` is read from inside the action tag, so its
/// position does not matter and either quote style works; a mention of
/// the type elsewhere in the block (a description, say) does not count.
/// The shape is read from the action's `<target>` element the same way.
/// None when the block is truncated (an action tag with no closing
/// `>` or a type-matching action with no close tag): the caller fails
/// closed on a malformed response — a truncated block is a server
/// error, not a block that happens to match.
pub(crate) fn request_block_matches_action(
    block: &str,
    action_type: &str,
    shape: ActionShape<'_>,
) -> Option<bool> {
    let mut rest = block;
    while let Some(pos) = rest.find("<action") {
        let after_tag = &rest[pos + "<action".len()..];
        let Some(first) = after_tag.chars().next() else {
            // The block ends mid-tag: truncated.
            return None;
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        let Some(end) = find_tag_end(after_tag) else {
            // An action tag with no closing `>` is truncated.
            return None;
        };
        let tag = &after_tag[..end];
        if tag_has_duplicate_attr(&format!("<action{tag}>")) {
            return None;
        }
        if tag_attr(tag, "type").is_some_and(|value| !valid_entity_refs(&value)) {
            return None;
        }
        let action_type_value = action_tag_type(tag);
        if action_type_value.as_deref() == Some(action_type) {
            if tag.trim_end().ends_with('/') {
                // Self-closing: no children, so no target — the shape
                // reads it as carrying nothing.
                if shape.matches_action(None)? {
                    return Some(true);
                }
            } else {
                let inner = &after_tag[end + 1..];
                let Some(close) = inner.find("</action>") else {
                    // A type-matching action without a close tag is
                    // truncated.
                    return None;
                };
                if shape.matches_action(Some(&inner[..close]))? {
                    return Some(true);
                }
                rest = &inner[close + "</action>".len()..];
                continue;
            }
        }
        rest = &after_tag[end..];
    }
    Some(false)
}

/// The `type` attribute of an `<action ...>` opening tag's text,
/// read order-tolerantly in either quote style. None when the tag
/// carries no `type` attribute. The attribute name must stand on its
/// own — `subtype="..."` must not match — so the character before
/// `type=` has to be whitespace.
pub(crate) fn action_tag_type(element: &str) -> Option<String> {
    tag_attr(element, "type").map(|value| xml_unescape(&value).trim().to_string())
}

/// The `<status ...>` element of `body` (without the closing
/// `>`), or None when there is none. The tag name must end at the tag
/// boundary, so `<statuscode>` is not a status element; the tag end
/// is found quote-aware, so a `>` inside an earlier attribute's
/// value does not cut the element short.
fn status_element(body: &str) -> Option<&str> {
    let pos = body.find("<status")?;
    let after_tag = &body[pos + "<status".len()..];
    // The tag name must end here: `<statuscode>` is not a status
    // element. The next character is whitespace, `/`, or `>`.
    let first = after_tag.chars().next()?;
    if !(first.is_whitespace() || first == '/' || first == '>') {
        return None;
    }
    let end = find_tag_end(after_tag)?;
    Some(&after_tag[..end])
}

/// True when an OBS response body carries `<status code="ok" ...>`.
/// The write endpoints (request `changestate`, source delete) answer
/// `render_ok` on success; any other status code in the body — or no
/// status element at all — reads as failure, never success.
pub(crate) fn parse_status_ok(body: &str) -> bool {
    // The code must be an attribute of this element, not text after it
    // — and it must be the `code` attribute, not a longer name that
    // ends in it (`mycode="ok"` is not `code="ok"`). The value is read
    // with `xml_attr`, which is quote-aware and tolerates whitespace
    // around `=`.
    status_element(body)
        .is_some_and(|element| xml_attr(element, "code").is_some_and(|code| code == "ok"))
}

/// The status code an OBS response body carries in its `<status>`
/// element, or None when the body carries no status element or no
/// `code` attribute.
pub(crate) fn parse_status_code(body: &str) -> Option<String> {
    status_element(body).and_then(|element| xml_attr(element, "code"))
}

/// The opening tag of the first `<name ...>` element in `body`
/// (without the closing `>`), or None when there is none. The name
/// must end at the tag boundary, so `<package>` does not match
/// `<packages>`.
pub(crate) fn find_element_tag<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}");
    let mut rest = body;
    while let Some(pos) = rest.find(&open) {
        let after_tag = &rest[pos + open.len()..];
        let first = after_tag.chars().next()?;
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        let end = find_tag_end(after_tag)?;
        return Some(&after_tag[..end]);
    }
    None
}

/// The attribute names on an opening tag's text (the text between
/// `<tag` and `>`), in order, without duplicates. The scan is
/// quote-aware: a name inside an earlier attribute's value is not
/// an attribute. An occurrence without a following `=` is not an
/// attribute, like [`tag_attr`].
pub(crate) fn tag_attr_names(element: &str) -> Vec<String> {
    xml_attr_names(element)
}

/// The text of the first `<data name="NAME">VALUE</data>` element in
/// a `<status>` document. None when there is no such element, or it
/// is self-closing (an empty value is not a result). The name is
/// matched exactly, quoted: `<data name="target_project">` does not
/// match a search for `project`.
pub(crate) fn status_data(body: &str, name: &str) -> Option<String> {
    // Read through the shared element walk: a `<data>` hidden in
    // a comment is not found, and a close tag inside a comment
    // does not truncate the value. The name attribute matches
    // exactly, so `target_project` never matches `project`.
    let found = elements(body, "data").ok()?;
    let (_, value) = found
        .into_iter()
        .find(|(open, _)| tag_attr(open, "name").as_deref() == Some(name))?;
    if value.is_empty() {
        return None;
    }
    Some(value)
}

/// True when `body` is a `<status code="invoked"/>` document: the
/// server queued the operation as a job instead of running it (a
/// project copy or a project release without `nodelay`). The same
/// tag-boundary discipline as [`parse_status_ok`]: the code must be
/// the `code` attribute of the `<status>` element itself, not text
/// after it and not a longer attribute name ending in it.
pub(crate) fn parse_status_invoked(body: &str) -> bool {
    let Some(pos) = body.find("<status") else {
        return false;
    };
    let after_tag = &body[pos + "<status".len()..];
    // The tag name must end here: `<statuscode>` is not a status
    // element. The next character is whitespace, `/`, or `>`.
    let first = match after_tag.chars().next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_whitespace() || first == '/' || first == '>') {
        return false;
    }
    // The code must be an attribute of this element, not text after it
    // — and it must be the `code` attribute, not a longer name that
    // ends in it (`mycode="invoked"` is not `code="invoked"`). The tag
    // end is found quote-aware, so a `>` inside an earlier attribute's
    // value does not cut the element short; the value is read with
    // `xml_attr`, which is quote-aware and tolerates whitespace
    // around `=`.
    let Some(end) = find_tag_end(after_tag) else {
        return false;
    };
    let element = &after_tag[..end];
    xml_attr(element, "code").is_some_and(|code| code == "invoked")
}

/// The value of attribute `name` in an opening tag's text, read
/// order-tolerantly in either quote style. The name must stand on its
/// own and the scan is quote-aware, so a `name=` inside an earlier
/// attribute's value cannot match; a malformed occurrence is skipped,
/// not fatal. An empty or whitespace-only value reads as absent —
/// entity-encoded whitespace (`&#32;`) counts too. The blank rule is
/// the shared one, see `crate::xml::xml_attr_blank`.
pub(crate) fn tag_attr(element: &str, name: &str) -> Option<String> {
    let raw = find_attr_raw(element, name)?;
    // The blank rule runs on the unescaped value: `&#32;` is a space
    // once read, so it is absent like a literal one. The raw slice is
    // still what is returned: callers unescape it.
    let blank = if raw.contains('&') {
        xml_attr_blank(&xml_unescape(raw))
    } else {
        xml_attr_blank(raw)
    };
    if blank {
        return None;
    }
    Some(raw.to_string())
}

/// Validate caller-supplied OBS names the way every `ObsClient` method
/// opens: each name must pass `valid_obs_name`, or the call fails as
/// `InvalidInput` naming the offending label and value. The one place
/// the project/package prelude lives, so a change to the message or
/// the validation lands everywhere at once. Server-provided names are
/// not validated here: those fail as `ServerError` at the source (see
/// the devel-record read).
pub(crate) fn validate_obs_names(names: &[(&str, &str)]) -> Result<(), GeectlError> {
    for (label, value) in names {
        if !valid_obs_name(value) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS {label} name: {value:?}"),
            ));
        }
    }
    Ok(())
}

/// The project/package pair every `ObsClient` method opens with, as
/// one call: [`validate_obs_names`] over the pair.
pub(crate) fn validate_project_package(project: &str, package: &str) -> Result<(), GeectlError> {
    validate_obs_names(&[("project", project), ("package", package)])
}

/// The fail-closed error for a body that is not the `<{root}>` document
/// it claims to be: the error carries a bounded preview of what was
/// received, so the failure is diagnosable instead of a bare "not a
/// <directory> document". The preview is the debug channel's redacting
/// preview: credential values are masked, binary bodies are never
/// dumped, and the text is capped at DEBUG_BODY_CAP bytes.
pub(crate) fn malformed_xml_document(body: &str, root: &str, kind: &str) -> GeectlError {
    let body = body.trim();
    let preview = format_body_preview(body);
    let received = if preview.is_empty() {
        "<empty response>".to_string()
    } else {
        preview
    };
    let kind = if kind.is_empty() {
        String::new()
    } else {
        format!("{kind} ")
    };
    GeectlError::new(
        ErrorKind::ServerError,
        format!("unexpected OBS {kind}response: not a <{root}> document; received: {received}"),
    )
}

/// The opened envelope of a `<{root}>` document: the opening tag's
/// text and, unless the root is self-closing, the inner XML between
/// the tags.
pub(crate) struct OpenXmlDocument<'a> {
    /// The opening tag without its closing `>`, e.g. `directory
    /// name="foo" srcmd5="..."`.
    pub(crate) open_tag: &'a str,
    /// The inner XML, or `None` for a self-closing root element.
    pub(crate) inner: Option<&'a str>,
}

/// Open a `<{root}>` document: trim, skip the XML prolog, check the
/// root element and its tag-name end, find the closing tag, and refuse
/// trailing content. The one envelope the `<directory>` and
/// `<revisionlist>` parsers share, so a strictness fix lands in all
/// of them at once. The opening tag ends at the first `>` outside a
/// quoted attribute value, the same quote-aware scan the
/// child-element loops use. A body that is not the document is a
/// fail-closed [`malformed_xml_document`] error, never an empty
/// answer.
pub(crate) fn open_xml_document<'a>(
    body: &'a str,
    root: &str,
    kind: &str,
) -> Result<OpenXmlDocument<'a>, GeectlError> {
    let body = body.trim();
    let malformed = || malformed_xml_document(body, root, kind);
    // The server may emit an XML prolog (`<?xml version="1.0"?>`)
    // before the root element; skip it. The prolog must terminate
    // (`?>`) — an unterminated prolog is malformed, not a missing
    // root element.
    let body = match skip_xml_prolog(body) {
        Ok(body) => body,
        Err(()) => return Err(malformed()),
    };
    let open_prefix = format!("<{root}");
    let Some(after_open) = body.strip_prefix(open_prefix.as_str()) else {
        return Err(malformed());
    };
    // The tag name must end here: the next character is whitespace,
    // `/`, or `>` — anything else means the root name is only a
    // prefix of a longer element name.
    let Some(first) = after_open.chars().next() else {
        return Err(malformed());
    };
    if !(first.is_whitespace() || first == '/' || first == '>') {
        return Err(malformed());
    }
    let Some(end) = find_tag_end(after_open) else {
        return Err(malformed());
    };
    let open_tag = &after_open[..end];
    let after_tag = &after_open[end + 1..];
    if open_tag.ends_with('/') {
        // Self-closing root: the slash directly precedes `>` — a
        // space between the slash and `>` is not self-closing.
        // No children, and nothing but whitespace may follow
        // the tag.
        if !after_tag.trim().is_empty() {
            return Err(malformed());
        }
        return Ok(OpenXmlDocument {
            open_tag,
            inner: None,
        });
    }
    // A slash separated from `>` by whitespace is a malformed tag:
    // `<root .../ >` is neither self-closing (the slash must directly
    // precede `>`) nor a valid open tag — reject it with or without a
    // closing tag, instead of reading it as an empty open element.
    // `find_tag_end` is quote-aware, so a trailing slash here sits
    // outside any quoted attribute value.
    if open_tag.trim_end().ends_with('/') {
        return Err(malformed());
    }
    // The close is the root's own: the shared element walk counts
    // nesting of the root's name and reads through comments and
    // CDATA, so a nested element of the same name, or a close tag
    // inside a comment, does not end the document early.
    let Some((close_start, elem_end)) = xml_element_span(body, 0, root) else {
        return Err(malformed());
    };
    // Nothing but whitespace may follow the closing tag.
    if !body[elem_end..].trim().is_empty() {
        return Err(malformed());
    }
    let inner_start = open_prefix.len() + end + 1;
    Ok(OpenXmlDocument {
        open_tag,
        inner: Some(&body[inner_start..close_start]),
    })
}

/// Restrict `entries` (server order, oldest first) to `range`.
/// A numeric bound compares revision numbers; an md5 bound resolves
/// to the revision carrying that md5 (an unknown md5 is an error,
/// never an empty list). A one-sided range from a single specifier
/// matches exactly that revision; `"a:b"` matches `a..=b`, and a
/// reversed range is an error.
pub(crate) fn filter_history(
    entries: Vec<HistoryEntry>,
    range: &RevisionRange,
) -> Result<Vec<HistoryEntry>, GeectlError> {
    let resolve = |spec: &RevisionSpec| -> Result<u64, GeectlError> {
        match spec {
            RevisionSpec::Rev(number) => Ok(*number),
            RevisionSpec::Sha(_) => Err(RevisionSpec::sha_not_obs_revision(
                "a history range names revision numbers or md5s",
            )),
            RevisionSpec::Md5(md5) => entries
                .iter()
                .find(|entry| entry.srcmd5.as_deref() == Some(md5.as_str()))
                .map(|entry| entry.rev)
                .ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("revision md5 {md5:?} not found in the package history"),
                    )
                }),
        }
    };
    let (low, high) = match (&range.from, &range.to) {
        (None, None) => return Ok(entries),
        (Some(from), None) => {
            let rev = resolve(from)?;
            (rev, rev)
        }
        (None, Some(to)) => {
            let rev = resolve(to)?;
            (0, rev)
        }
        (Some(from), Some(to)) => {
            let from = resolve(from)?;
            let to = resolve(to)?;
            if from > to {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("reversed revision range: {from}..{to}"),
                ));
            }
            (from, to)
        }
    };
    Ok(entries
        .into_iter()
        .filter(|entry| entry.rev >= low && entry.rev <= high)
        .collect())
}

/// The text of the first `<tag>...</tag>` element in `block`, or
/// None when there is none. The text is XML-unescaped. A
/// self-closing `<tag/>` carries no text and reads as None. A whitespace-only value reads as absent, like a blank attribute: one blank rule per field kind, on the unescaped value — NBSP is character data here, not whitespace.
pub(crate) fn element_text(block: &str, tag: &str) -> Option<String> {
    // The first element through the shared walk: hidden in a
    // comment it is not found, a close tag inside a comment or
    // CDATA does not truncate it, and a nested element of the
    // same name reads whole. An unterminated element carries
    // no text to read.
    let spans = xml_descendant_spans(block, tag).ok()?;
    let &(_, tag_end, close_start, _, self_closing) = spans.first()?;
    if self_closing {
        return None;
    }
    let text = xml_unescape(&block[tag_end..close_start]);
    if xml_content_blank(&text) {
        return None;
    }
    Some(text)
}

/// The text of the single `<tag>...</tag>` element in `block`, or
/// None when there is none. The text is XML-unescaped. A second
/// `<tag>` is a server error: a single-value child with two
/// occurrences has no defined kept value, so the response is
/// rejected instead of read as the first occurrence. The parent
/// element names the duplicate in the error, and `subject` names
/// the response being parsed, so a repositories read does not blame
/// the project meta response. Unlike [`element_text`], an
/// unterminated `<tag>` is an error, not an absent value. A whitespace-only value reads as absent, like [`element_text`].
pub(crate) fn single_element_text(
    block: &str,
    tag: &str,
    parent: &str,
    subject: &str,
) -> Result<Option<String>, GeectlError> {
    let found = elements(block, tag)?;
    if found.len() > 1 {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected {subject}: duplicate <{tag}> in <{parent}>"),
        ));
    }
    Ok(found
        .into_iter()
        .next()
        .map(|(_, inner)| xml_unescape(&inner))
        .filter(|text| !xml_content_blank(text)))
}

/// Each `<tag ...>...</tag>` (or self-closing `<tag .../>`) element
/// in `block`, as `(opening-tag text, inner text)`. The tag name must
/// stand on its own. Only an unterminated element of the searched
/// tag itself is an error; other malformed content is skipped, the
/// failed `<` reading as text. The search reads through the shared
/// child walk, so an element hidden in a comment or a CDATA section
/// is never found, and nested elements of the same name read as one
/// whole element.
pub(crate) fn elements(block: &str, tag: &str) -> Result<Vec<(String, String)>, GeectlError> {
    let malformed = || {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS response: malformed <{tag}> element"),
        )
    };
    let spans = xml_descendant_spans(block, tag).map_err(|_| malformed())?;
    let mut out = Vec::new();
    for &(start, tag_end, close_start, _elem_end, self_closing) in &spans {
        // The opening-tag text starts past `<tag`, as before: the
        // callers read attributes out of it.
        let open = &block[start + 1 + tag.len()..tag_end - 1];
        if self_closing {
            out.push((open.to_string(), String::new()));
            continue;
        }
        // The inner text runs to the element's own close tag,
        // as the shared walk located it.
        out.push((open.to_string(), block[tag_end..close_start].to_string()));
    }
    Ok(out)
}

/// The `<person userid role/>` and `<group groupid role/>` children
/// of a meta document. An element without its name or role attribute
/// is skipped, not an error: only the meta envelope itself is
/// validated here.
pub(crate) fn meta_roles(block: &str) -> Result<(Vec<NamedRole>, Vec<NamedRole>), GeectlError> {
    let mut persons = Vec::new();
    for (element, _) in elements(block, "person")? {
        if let (Some(name), Some(role)) = (tag_attr(&element, "userid"), tag_attr(&element, "role"))
        {
            persons.push(NamedRole {
                name: xml_unescape(&name),
                role: xml_unescape(&role),
                email: None,
                realname: None,
            });
        }
    }
    let mut groups = Vec::new();
    for (element, _) in elements(block, "group")? {
        if let (Some(name), Some(role)) =
            (tag_attr(&element, "groupid"), tag_attr(&element, "role"))
        {
            groups.push(NamedRole {
                name: xml_unescape(&name),
                role: xml_unescape(&role),
                email: None,
                realname: None,
            });
        }
    }
    Ok((persons, groups))
}

/// Split a meta document into its root opening-tag text and inner
/// text. The body must be a `<root>` document: a body that is not
/// one (empty, truncated, or some other document) is an error, never
/// a meta with no name. A self-closing root reads as an empty inner
/// text.
pub(crate) fn meta_envelope<'a>(
    body: &'a str,
    root: &str,
) -> Result<(String, &'a str), GeectlError> {
    // The shared envelope: prolog skipped, opening tag ends at the
    // first `>` outside a quoted attribute value, a self-closing
    // root carries no inner text and nothing may follow it, and
    // the close is the root's own (nested elements of the same
    // name read whole).
    let doc = open_xml_document(body, root, "meta").map_err(|_| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS meta response: not a <{root}> document"),
        )
    })?;
    Ok((doc.open_tag.to_string(), doc.inner.unwrap_or_default()))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_project_package_rejects_an_invalid_name() {
        // The shared prelude keeps the message and the kind: an
        // invalid project or package fails as InvalidInput naming
        // the offending label and value.
        assert!(validate_project_package("home:alice", "foo").is_ok());
        let err = validate_project_package("home/alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid OBS project name"));
        let err = validate_project_package("home:alice", "foo/bar").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid OBS package name"));
        assert!(validate_obs_names(&[("repository", "openSUSE:Factory")]).is_ok());
        assert!(validate_obs_names(&[("repository", "bad/name")]).is_err());
    }

    #[test]
    fn map_maintenance_permission_denied_names_update_fallback_on_auth_failed() {
        let err = GeectlError::new(
            ErrorKind::AuthFailed,
            "https://api.opensuse.org/source?cmd=branch returned 403",
        );
        let mapped = map_maintenance_permission_denied(err, "branching maintained package foo");
        assert_eq!(mapped.kind(), ErrorKind::AuthFailed);
        assert_eq!(
            mapped.context,
            "permission denied branching maintained package foo (https://api.opensuse.org/source?cmd=branch returned 403); branch the package from the :Update project instead",
        );
    }

    #[test]
    fn map_maintenance_permission_denied_passes_other_kinds_through() {
        let err = GeectlError::new(
            ErrorKind::NotFound,
            "https://api.opensuse.org/source/foo returned 404",
        );
        let mapped = map_maintenance_permission_denied(err, "branching maintained package foo");
        assert_eq!(mapped.kind(), ErrorKind::NotFound);
        assert_eq!(
            mapped.context,
            "https://api.opensuse.org/source/foo returned 404",
        );
    }

    #[test]
    fn map_maintenance_permission_denied_preserves_status_and_proven_creation() {
        // A definitive denial keeps its status through the
        // remap; a creation-proven error passes through
        // untouched, like an ambiguous one.
        let err = GeectlError::new(
            ErrorKind::AuthFailed,
            "https://api.opensuse.org/source?cmd=branch returned 403",
        )
        .with_status(403);
        let mapped = map_maintenance_permission_denied(err, "branching maintained package foo");
        assert_eq!(mapped.status(), Some(403));
        assert!(mapped.context.contains(":Update project instead"));
        let err = GeectlError::new(ErrorKind::AuthFailed, "already created")
            .with_status(503)
            .with_creation_proven();
        let mapped = map_maintenance_permission_denied(err, "branching maintained package foo");
        assert_eq!(mapped.context, "already created");
        assert_eq!(mapped.status(), Some(503));
        assert!(mapped.creation_proven());
    }

    #[test]
    fn bare_authority_rejects_control_characters() {
        // A control character is not whitespace, so the whitespace
        // check alone lets it into a base URL that is then
        // string-concatenated into every request URL.
        assert!(is_bare_authority("api.opensuse.org"));
        assert!(is_bare_authority("api.opensuse.org:443"));
        assert!(is_bare_authority("[::1]:8080"));
        assert!(!is_bare_authority("api.opensuse.org\x01"));
        assert!(!is_bare_authority("api.opensuse.org\x7f"));
        assert!(!is_bare_authority("api.opensuse.org\x01:443"));
        assert!(!is_bare_authority("api.opensuse.org "));
    }

    #[test]
    fn parse_search_matches_counts() {
        assert_eq!(
            parse_search_matches("<collection matches=\"3\"></collection>"),
            Some(3)
        );
        assert_eq!(
            parse_search_matches("<collection matches=\"0\"></collection>"),
            Some(0)
        );
        assert_eq!(parse_search_matches("<collection></collection>"), None);
        // Either quote style carries the count.
        assert_eq!(
            parse_search_matches("<collection matches='7'></collection>"),
            Some(7)
        );
    }

    #[test]
    fn quoted_attr_value_skips_a_malformed_first_occurrence() {
        // An unquoted first occurrence does not stop the scan: the
        // well-formed later one wins.
        assert_eq!(
            quoted_attr_value(" project=devel:bad project=\"devel:foo\"", "project"),
            Some("devel:foo".to_string())
        );
        // An unterminated first occurrence likewise does not stop it:
        // its opening quote never closes (the later value quotes with
        // the other style, so it cannot close the first one).
        assert_eq!(
            quoted_attr_value(" project=\"devel:bad project='devel:foo'", "project"),
            Some("devel:foo".to_string())
        );
        // Every occurrence malformed: None, not a partial value.
        assert_eq!(quoted_attr_value(" project=devel:bad", "project"), None);
        assert_eq!(quoted_attr_value(" project=\"devel:bad", "project"), None);
    }

    #[test]
    fn quoted_attr_value_matches_the_attribute_name_only() {
        // `subproject="..."` must not match `project=`.
        assert_eq!(quoted_attr_value(" subproject=\"foo\"", "project"), None);
        // With both present, the real `project` value wins.
        assert_eq!(
            quoted_attr_value(" subproject=\"foo\" project=\"bar\"", "project"),
            Some("bar".to_string())
        );
    }

    #[test]
    fn quoted_attr_value_tolerates_whitespace_and_a_name_inside_a_value() {
        // Whitespace around `=` is the same attribute.
        assert_eq!(
            quoted_attr_value(" project = \"devel:foo\"", "project"),
            Some("devel:foo".to_string())
        );
        assert_eq!(
            quoted_attr_value(" project= \"devel:foo\"", "project"),
            Some("devel:foo".to_string())
        );
        // `project=` inside an earlier attribute's value must not
        // match: the real `project` attribute follows it.
        assert_eq!(
            quoted_attr_value(" title=\"see project=x\" project=\"devel:foo\"", "project"),
            Some("devel:foo".to_string())
        );
    }

    #[test]
    fn parse_created_request_extracts_id_and_creator() {
        assert_eq!(
            parse_created_request("<request id=\"1400001\" creator=\"scarabeus_iv\"></request>"),
            Some(("1400001".to_string(), "scarabeus_iv".to_string()))
        );
        assert_eq!(parse_created_request("<request></request>"), None);
        assert_eq!(
            parse_created_request("<request id=\"abc\"></request>"),
            None
        );
        assert_eq!(parse_created_request(""), None);
        // The attribute order does not matter, and either quote style
        // works: both are read from inside the request tag.
        assert_eq!(
            parse_created_request("<request creator=\"scarabeus_iv\" id=\"1400001\"></request>"),
            Some(("1400001".to_string(), "scarabeus_iv".to_string()))
        );
        assert_eq!(
            parse_created_request("<request id='1400001' creator='scarabeus_iv'></request>"),
            Some(("1400001".to_string(), "scarabeus_iv".to_string()))
        );
        // No creator, or an empty one, names nobody: None, not a
        // filing to classify blindly.
        assert_eq!(
            parse_created_request("<request id=\"1400001\"></request>"),
            None
        );
        assert_eq!(
            parse_created_request("<request id=\"1400001\" creator=\"\"></request>"),
            None
        );
    }

    #[test]
    fn request_tag_id_skips_a_malformed_first_occurrence() {
        // An unquoted first occurrence does not stop the scan: the
        // well-formed later one wins.
        assert_eq!(
            request_tag_id(" id=abc id=\"1400001\""),
            Some("1400001".to_string())
        );
        // An unterminated first occurrence likewise does not stop it:
        // its opening quote never closes (the later value quotes with
        // the other style, so it cannot close the first one).
        assert_eq!(
            request_tag_id(" id=\"1400001 id='1400002'"),
            Some("1400002".to_string())
        );
        // A non-numeric first occurrence likewise does not stop it.
        assert_eq!(
            request_tag_id(" id=\"abc\" id=\"1400001\""),
            Some("1400001".to_string())
        );
        // Every occurrence malformed: None, not a partial id.
        assert_eq!(request_tag_id(" id=abc"), None);
        assert_eq!(request_tag_id(" id=\"abc\""), None);
        assert_eq!(request_tag_id(" id=\"1400001"), None);
        assert_eq!(request_tag_id(" id="), None);
    }

    #[test]
    fn parse_request_ids_requires_a_matches_count() {
        // A collection without its matches count is unexpected, not
        // empty: without the count a malformed response would read as
        // "no requests", which is exactly the answer that lets a
        // delete or a refile proceed.
        assert_eq!(parse_request_ids("<collection></collection>"), None);
        assert_eq!(parse_request_ids(""), None);
        assert_eq!(
            parse_request_ids("<collection matches=\"0\"></collection>"),
            Some(vec![])
        );
        // The count says there are requests but none parsed: the
        // server changed shape, and an empty list would let the
        // filing dedup pass and the delete pre-check proceed.
        assert_eq!(
            parse_request_ids("<collection matches=\"1\"></collection>"),
            None
        );
        assert_eq!(
            parse_request_ids(
                "<collection matches=\"1\"><request creator=\"scarabeus_iv\" /></collection>"
            ),
            None
        );
        // A truncated page (fewer rows than the advertised total)
        // cannot prove the absence of a blocking request.
        assert_eq!(
            parse_request_ids("<collection matches=\"2\"><request id=\"1\"/></collection>"),
            None
        );
        assert_eq!(
            parse_request_ids(
                "<collection matches=\"1\"><request id=\"1\"/><request id=\"2\"/></collection>"
            ),
            None
        );
    }

    #[test]
    fn parse_status_ok_reads_the_status_code() {
        assert!(parse_status_ok("<status code=\"ok\" />"));
        assert!(parse_status_ok("<status code=\"ok\"/>"));
        assert!(!parse_status_ok(
            "<status code=\"not_found\"><summary>no such request</summary></status>"
        ));
        assert!(!parse_status_ok("<status code=\"deleted\" />"));
        assert!(!parse_status_ok(""));
        assert!(!parse_status_ok("<request id=\"1398492\" />"));
        // A `code="ok"` outside the status element does not count.
        assert!(!parse_status_ok("<other code=\"ok\" />"));
        // A `code="ok"` inside a longer attribute name is not the
        // status code.
        assert!(!parse_status_ok("<status mycode=\"ok\" />"));
        assert!(parse_status_ok("<status code='ok' />"));
    }

    #[test]
    fn parse_status_code_reads_the_code() {
        assert_eq!(
            parse_status_code("<status code=\"ok\" />"),
            Some("ok".to_string())
        );
        assert_eq!(
            parse_status_code(
                "<status code=\"not_found\"><summary>no such request</summary></status>"
            ),
            Some("not_found".to_string())
        );
        assert_eq!(parse_status_code(""), None);
        assert_eq!(parse_status_code("<request id=\"1398492\" />"), None);
        assert_eq!(parse_status_code("<status mycode=\"ok\" />"), None);
    }

    #[test]
    fn parse_submit_request_ids_keeps_only_submit_requests() {
        // The search response carries full request elements: a
        // submit action counts, a delete action does not, and a
        // self-closing request tag carries no action at all.
        assert_eq!(
            parse_submit_request_ids(
                "<collection matches=\"3\"><request id=\"1\"><action type=\"submit\"><source project=\"a\" package=\"foo\" /><target project=\"b\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"2\"><action type=\"delete\"><target project=\"b\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"3\" /></collection>"
            ),
            Some(vec!["1".to_string()])
        );
        // All non-submit still parses: the answer is an empty list,
        // not an error — that is "no open submit request".
        assert_eq!(
            parse_submit_request_ids(
                "<collection matches=\"1\"><request id=\"2\"><action type=\"delete\"><target project=\"b\" package=\"foo\" /></action><state name=\"new\" /></request></collection>"
            ),
            Some(vec![])
        );
        // Not a collection, or no count, or a count with nothing
        // parsed, is unexpected, never empty.
        assert_eq!(parse_submit_request_ids(""), None);
        assert_eq!(parse_submit_request_ids("<collection></collection>"), None);
        assert_eq!(
            parse_submit_request_ids("<collection matches=\"1\"></collection>"),
            None
        );
        // The action type is read from the tag, not the raw text: a
        // description mentioning submit does not count.
        assert_eq!(
            parse_submit_request_ids(
                "<collection matches=\"1\"><request id=\"2\"><action type=\"delete\" /><description>submit this please</description></request></collection>"
            ),
            Some(vec![])
        );
        // Either quote style works, and the type may sit anywhere in
        // the action tag.
        assert_eq!(
            parse_submit_request_ids(
                "<collection matches=\"1\"><request id=\"2\"><action foo=\"x\" type='submit' /></request></collection>"
            ),
            Some(vec!["2".to_string()])
        );
    }

    #[test]
    fn parse_submit_request_ids_for_forward_hop_scopes_to_one_action() {
        // Three open submit requests from the same creator: one for
        // the hop, one for the same target from another source, one
        // spreading the hop across two actions. Only the first counts:
        // the supersede must never close a request that is not the
        // same forward.
        let body = "<collection matches=\"3\"><request id=\"1\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"2\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"3\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:other\" package=\"foo\" /></action><action type=\"submit\"><source project=\"home:alice\" package=\"bar\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>";
        assert_eq!(
            parse_submit_request_ids_for_forward_hop(
                body,
                "scarabeus_iv",
                "home:scarabeus_iv",
                "foo",
                "devel:languages:python",
                "foo",
            ),
            Some(vec!["1".to_string()])
        );
    }

    #[test]
    fn parse_submit_request_ids_truncated_action_is_malformed() {
        // A type-matching action with no close tag is a malformed
        // response, not a block: the parse fails so filing reports a
        // server error instead of "already targets".
        assert_eq!(
            parse_submit_request_ids(
                "<collection matches=\"1\"><request id=\"1\"><action type=\"submit\"><target project=\"b\" package=\"foo\" /></request></collection>"
            ),
            None
        );
        // An action tag with no closing `>` is truncated the same way.
        assert_eq!(
            parse_submit_request_ids(
                "<collection matches=\"1\"><request id=\"1\"><action type=\"submit\"</request></collection>"
            ),
            None
        );
    }

    #[test]
    fn parse_request_ids_refuse_duplicate_and_entity_forms() {
        assert!(
            parse_request_ids(r#"<collection matches="1"><request id="1" id="2"/></collection>"#)
                .is_none()
        );
        assert!(parse_request_ids(
            r#"<!-- <collection matches="0"> --><collection matches="1"><request id="7"/></collection>"#
        )
        .is_some_and(|ids| ids == vec!["7".to_string()]));
        // Inner action type duplicate/entity fabricates absence.
        assert!(parse_request_ids_with_creators(
            r#"<collection matches="1"><request id="1" creator="alice"><action type="delete" type="submit"><target project="openSUSE:Factory" package="bash"/></action></request></collection>"#,
            "submit",
            ActionShape::Any,
        )
        .is_none());
        assert!(parse_request_ids_with_creators(
            r#"<collection matches="1"><request id="1" creator="ali&bogus;ce"><action type="submit"><target project="openSUSE:Factory" package="bash"/></action></request></collection>"#,
            "submit",
            ActionShape::Any,
        )
        .is_none());
        assert!(parse_request_ids_with_targets(
            r#"<collection matches="1"><request id="1" id="2"><action type="submit"><target project="openSUSE:Factory" package="bash"/></action></request></collection>"#,
            "submit",
            ActionShape::Any,
        )
        .is_none());
    }

    #[test]
    fn commented_markup_and_known_entities() {
        // Commented rows are not rows.
        assert_eq!(
            parse_request_ids(r#"<collection matches="0"><!-- <request id="9"/> --></collection>"#),
            Some(Vec::new())
        );
        // Known entities resolve before comparison.
        let ids = parse_request_ids_with_creators(
            r#"<collection matches="1"><request id="1" creator="ali&#99;e"><action type="sub&#109;it"><target project="openSUSE:Factory" package="bash"/></action></request></collection>"#,
            "submit",
            ActionShape::Any,
        )
        .expect("entity forms parse");
        assert_eq!(ids, vec![("1".to_string(), Some("alice".to_string()))]);
        // DOCTYPE before the envelope is skipped.
        assert_eq!(
            parse_request_ids(
                r#"<!DOCTYPE collection><collection matches="1"><request id="7"/></collection>"#
            ),
            Some(vec!["7".to_string()])
        );
    }

    #[test]
    fn parse_request_ids_collects_all_ids() {
        assert_eq!(
            parse_request_ids(
                "<collection matches=\"2\"><request id=\"1398492\" /><request id=\"1398493\" /></collection>"
            ),
            Some(vec!["1398492".to_string(), "1398493".to_string()])
        );
        assert_eq!(
            parse_request_ids("<collection matches=\"0\"></collection>"),
            Some(vec![])
        );
        // Not a collection at all: unexpected, not empty.
        assert_eq!(parse_request_ids("<request id=\"1398492\" />"), None);
        assert_eq!(parse_request_ids(""), None);
        // A malformed id hides a request: unexpected, not partial.
        assert_eq!(
            parse_request_ids("<collection matches=\"1\"><request id=\"abc\" /></collection>"),
            None
        );
        // A `>` inside a quoted attribute value does not end the
        // request tag early and drop the id after it.
        assert_eq!(
            parse_request_ids(
                "<collection matches=\"1\"><request creator=\"a>b\" id=\"1398492\" /></collection>"
            ),
            Some(vec!["1398492".to_string()])
        );
        // The id is read from inside the request tag: the attribute
        // order does not matter, and either quote style works.
        assert_eq!(
            parse_request_ids(
                "<collection matches=\"2\"><request creator=\"scarabeus_iv\" id=\"1398492\" /><request id='1398493' /></collection>"
            ),
            Some(vec!["1398492".to_string(), "1398493".to_string()])
        );
    }

    #[test]
    fn parse_status_invoked_reads_the_status_code() {
        assert!(parse_status_invoked(
            "<status code=\"invoked\"><summary>Job invoked</summary></status>"
        ));
        assert!(parse_status_invoked("<status code=\"invoked\" />"));
        assert!(!parse_status_invoked("<status code=\"ok\" />"));
        assert!(!parse_status_invoked("<status code=\"error\" />"));
        assert!(!parse_status_invoked(""));
        assert!(!parse_status_invoked("<other code=\"invoked\" />"));
        assert!(!parse_status_invoked("<status mycode=\"invoked\" />"));
        assert!(parse_status_invoked("<status code='invoked' />"));
    }

    #[test]
    fn parse_status_readers_tolerate_whitespace_and_gt_in_values() {
        // Whitespace around `=` is the same attribute.
        assert!(parse_status_ok("<status code = \"ok\" />"));
        assert!(parse_status_ok("<status code= \"ok\" />"));
        assert!(parse_status_invoked("<status code = \"invoked\" />"));
        // A `>` inside an earlier attribute's value does not cut the
        // element short: the code after it still reads.
        assert!(parse_status_ok("<status summary=\"a > b\" code=\"ok\" />"));
        assert!(parse_status_ok("<status code=\"ok\" summary=\"x>y\"/>"));
        assert!(parse_status_invoked(
            "<status summary=\"a > b\" code=\"invoked\" />"
        ));
        // Still fail-closed on the wrong code.
        assert!(!parse_status_ok("<status code = \"failed\" />"));
        assert!(!parse_status_invoked("<status code = \"ok\" />"));
    }

    #[test]
    fn slash_split_drops_empty_segments() {
        // No slash, leading/trailing slash, middle slash, `//` and
        // `/////////` collapse (empty segments dropped).
        assert_eq!(split_slash_segments("foo"), vec!["foo"]);
        assert_eq!(split_slash_segments("a/b"), vec!["a", "b"]);
        assert_eq!(split_slash_segments("/a/b"), vec!["a", "b"]);
        assert_eq!(split_slash_segments("a/b/"), vec!["a", "b"]);
        assert_eq!(split_slash_segments("a//b"), vec!["a", "b"]);
        assert!(split_slash_segments("//").is_empty());
        assert!(split_slash_segments("/////////").is_empty());
        assert!(split_slash_segments("").is_empty());
    }

    #[test]
    fn project_package_split_needs_exactly_two_segments() {
        assert_eq!(
            parse_project_package("devel:languages:python/foo").unwrap(),
            ("devel:languages:python".to_string(), "foo".to_string())
        );
        assert_eq!(
            parse_project_package("/a/b/").unwrap(),
            ("a".to_string(), "b".to_string())
        );
        assert!(parse_project_package("foo").is_err());
        assert!(parse_project_package("").is_err());
        assert!(parse_project_package("a/b/c").is_err());
        assert!(parse_project_package("a//b/c").is_err());
    }

    #[test]
    fn tag_attr_reads_either_quote_style_in_any_order() {
        assert_eq!(
            tag_attr("entry name=\"foo\" md5=\"abc\"", "name").as_deref(),
            Some("foo")
        );
        assert_eq!(
            tag_attr("entry md5='abc' name='foo'", "name").as_deref(),
            Some("foo")
        );
        // The name must stand on its own: `myname` does not match.
        assert_eq!(tag_attr("entry myname=\"foo\"", "name"), None);
        assert_eq!(tag_attr("entry name=\"\"", "name"), None);
        assert_eq!(tag_attr("entry", "name"), None);
    }

    #[test]
    fn tag_attr_reads_a_whitespace_only_value_as_absent() {
        // A value of only whitespace carries no name, code, or hash:
        // it reads as absent, like an empty value.
        assert_eq!(tag_attr("entry name=\" \"", "name"), None);
        assert_eq!(tag_attr("entry name=\"  \t \"", "name"), None);
        assert_eq!(tag_attr("entry name=' '", "name"), None);
        // NBSP is whitespace for attribute values: it reads as
        // absent too.
        assert_eq!(tag_attr("entry name=\"\u{a0}\"", "name"), None);
        // Entity-encoded whitespace is whitespace once read:
        // `&#32;` and `&#160;` are absent too.
        assert_eq!(tag_attr("entry name=\"&#32;\"", "name"), None);
        assert_eq!(tag_attr("entry name=\"&#x20;\"", "name"), None);
        assert_eq!(tag_attr("entry name=\"&#160;\"", "name"), None);
        assert_eq!(tag_attr("entry name=\"&#xA0;\"", "name"), None);
        // A value with real content keeps its surrounding spaces:
        // only an all-whitespace value is absent, nothing is trimmed.
        assert_eq!(
            tag_attr("entry name=\" foo \"", "name").as_deref(),
            Some(" foo ")
        );
        // A value with real content keeps its raw form: callers
        // unescape it, so `&#32;` before `foo` stays encoded here.
        assert_eq!(
            tag_attr("entry name=\"&#32;foo\"", "name").as_deref(),
            Some("&#32;foo")
        );
    }

    #[test]
    fn element_text_reads_a_whitespace_only_value_as_absent() {
        // A value of only XML whitespace carries nothing: it reads as absent, like a blank attribute.
        assert_eq!(element_text("<title> </title>", "title"), None);
        assert_eq!(element_text("<title>  \t </title>", "title"), None);
        // Entity-encoded whitespace is whitespace once read.
        assert_eq!(element_text("<title>&#32;</title>", "title"), None);
        // A value with real content keeps its surrounding spaces.
        assert_eq!(
            element_text("<title> foo </title>", "title").as_deref(),
            Some(" foo ")
        );
        // NBSP is character data in element content, not whitespace.
        assert_eq!(
            element_text("<title>\u{a0}</title>", "title").as_deref(),
            Some("\u{a0}")
        );
    }

    #[test]
    fn element_text_and_status_data_read_past_commented_closes() {
        // A close tag inside a comment does not truncate the
        // value, and an element hidden in a comment is not found.
        assert_eq!(
            element_text("<error><!-- </error> -->boom</error>", "error").as_deref(),
            Some("<!-- </error> -->boom")
        );
        assert_eq!(
            element_text("<!-- <error>hidden</error> -->", "error"),
            None
        );
        assert_eq!(
            status_data(
                "<status><data name=\"target_project\"><!-- </data> -->home:foo</data></status>",
                "target_project"
            )
            .as_deref(),
            Some("<!-- </data> -->home:foo")
        );
    }

    #[test]
    fn single_element_text_reads_a_whitespace_only_value_as_absent() {
        assert_eq!(
            single_element_text("<title> </title>", "title", "package", "test").unwrap(),
            None
        );
        assert_eq!(
            single_element_text("<title> foo </title>", "title", "package", "test")
                .unwrap()
                .as_deref(),
            Some(" foo ")
        );
    }

    #[test]
    fn tag_attr_tolerates_whitespace_and_skips_a_malformed_first_occurrence() {
        // Whitespace around `=` is the same attribute.
        assert_eq!(
            tag_attr("entry name = \"foo\"", "name").as_deref(),
            Some("foo")
        );
        assert_eq!(
            tag_attr("entry name= \"foo\"", "name").as_deref(),
            Some("foo")
        );
        // `name=` inside an earlier attribute's value must not match:
        // the real `name` attribute follows it.
        assert_eq!(
            tag_attr("entry details=\"see name=x\" name=\"foo\"", "name").as_deref(),
            Some("foo")
        );
        // A malformed first occurrence does not stop the scan: the
        // well-formed later one wins.
        assert_eq!(
            tag_attr("entry name=bad name=\"foo\"", "name").as_deref(),
            Some("foo")
        );
        // Either quote style still works with whitespace.
        assert_eq!(
            tag_attr("entry name = 'foo'", "name").as_deref(),
            Some("foo")
        );
    }

    #[test]
    fn tag_attr_names_lists_attributes_in_order() {
        assert_eq!(
            tag_attr_names("entry name=\"foo\" md5=\"abc\""),
            vec!["name".to_string(), "md5".to_string()]
        );
        // A name inside an earlier attribute's value is not an attribute.
        assert_eq!(
            tag_attr_names("entry details=\"see name=x\" name=\"foo\""),
            vec!["details".to_string(), "name".to_string()]
        );
        // An occurrence without a following `=` is not an attribute,
        // and a repeated attribute is listed once.
        assert_eq!(
            tag_attr_names("entry name=\"foo\" name=\"bar\" stray"),
            vec!["name".to_string()]
        );
        assert_eq!(tag_attr_names("entry"), Vec::<String>::new());
        // A `>` inside a quoted value does not end the tag.
        assert_eq!(
            tag_attr_names("download url=\"https://example.com/?a=b>c\" arch=\"x86_64\""),
            vec!["url".to_string(), "arch".to_string()]
        );
        // Single-quoted values work the same way.
        assert_eq!(
            tag_attr_names("download url='https://example.com/?a=b>c' arch='x86_64'"),
            vec!["url".to_string(), "arch".to_string()]
        );
    }

    fn mixed_action_collection() -> &'static str {
        "<collection matches=\"4\">\
        <request id=\"1\" creator=\"alice\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request>\
        <request id=\"2\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"review\" /></request>\
        <request id=\"3\" creator=\"alice\"><action type=\"change_devel\"><source project=\"devel:languages:python\" package=\"foo\" /><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"new\" /></request>\
        <request id=\"4\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"declined\" /></request>\
        </collection>"
    }

    #[test]
    fn parse_request_ids_for_action_filters_by_type() {
        let body = mixed_action_collection();
        assert_eq!(
            parse_request_ids_for_action(body, "maintenance_incident", ActionShape::Any, None)
                .unwrap(),
            vec!["2".to_string()]
        );
        assert_eq!(
            parse_request_ids_for_action(body, "change_devel", ActionShape::Any, None).unwrap(),
            vec!["3".to_string()]
        );
        assert_eq!(
            parse_request_ids_for_action(body, "delete", ActionShape::Any, None).unwrap(),
            vec!["4".to_string()]
        );
        // The submit path delegates to the same parser.
        assert_eq!(
            parse_submit_request_ids(body).unwrap(),
            vec!["1".to_string()]
        );
    }

    #[test]
    fn parse_request_ids_with_creators_partitions_one_response() {
        let body = "<collection matches=\"3\"><request id=\"1\" creator=\"alice\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"2\" creator=\"bob\"><action type=\"submit\"><source project=\"home:bob\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"3\"><action type=\"submit\"><source project=\"home:carol\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>";
        assert_eq!(
            parse_request_ids_with_creators(body, "submit", ActionShape::Any).unwrap(),
            vec![
                ("1".to_string(), Some("alice".to_string())),
                ("2".to_string(), Some("bob".to_string())),
                ("3".to_string(), None),
            ]
        );
        // The creator filter is the same partition narrowed: an
        // unattributed request never matches a creator.
        assert_eq!(
            parse_request_ids_for_action(body, "submit", ActionShape::Any, Some("alice")).unwrap(),
            vec!["1".to_string()]
        );
    }

    #[test]
    fn parse_request_ids_for_action_filters_delete_shape() {
        let body = "<collection matches=\"5\"><request id=\"1\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"2\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" package=\"bar\" /></action><state name=\"new\" /></request><request id=\"3\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" repository=\"standard\" /></action><state name=\"new\" /></request><request id=\"4\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" /></action><state name=\"new\" /></request><request id=\"5\" creator=\"alice\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"new\" /></request></collection>";
        // A package delete is blocked by the same package and by a
        // whole-project delete, not by another package or a repository.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "delete",
                ActionShape::DeleteTarget {
                    package: Some("foo"),
                    repository: None,
                },
                None
            )
            .unwrap(),
            vec!["1".to_string(), "4".to_string()]
        );
        // A repository delete: the same repository, or whole-project.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "delete",
                ActionShape::DeleteTarget {
                    package: None,
                    repository: Some("standard"),
                },
                None
            )
            .unwrap(),
            vec!["3".to_string(), "4".to_string()]
        );
        // A whole-project delete: a whole-project delete blocks it,
        // and so does a repository delete — the two share the server's
        // delete identity, which carries no repository.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "delete",
                ActionShape::DeleteTarget {
                    package: None,
                    repository: None,
                },
                None
            )
            .unwrap(),
            vec!["3".to_string(), "4".to_string()]
        );
    }

    #[test]
    fn parse_request_ids_for_action_filters_release_source() {
        let body = "<collection matches=\"5\"><request id=\"1\" creator=\"alice\"><action type=\"release\"><source project=\"home:alice\" package=\"foo\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"2\" creator=\"alice\"><action type=\"release\"><source project=\"home:alice\" package=\"bar\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"bar\" /></action><state name=\"new\" /></request><request id=\"3\" creator=\"alice\"><action type=\"release\"><source project=\"home:other\" package=\"foo\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></action><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"4\" creator=\"alice\"><action type=\"release\" /><state name=\"new\" /></request><request id=\"5\" creator=\"alice\"><action type=\"release\"><source project=\"home:alice\" /></action><state name=\"new\" /></request></collection>";
        // A per-package check matches only a release action whose
        // source names that package in the same action: request 3
        // has a release for another source and a submit from this
        // one, and neither action is the release being filed — the
        // request-level search would still match it, so the shape
        // is what keeps it from spuriously blocking. Request 5 is a
        // stored project-level release (source, no package): it
        // covers every package, so it blocks a per-package filing
        // too. A release action with no source at all (request 4)
        // blocks fail-closed: it is malformed, and slipping past
        // the dedup would file a duplicate.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "release",
                ActionShape::ReleaseSource {
                    source_project: "home:alice",
                    source_package: Some("foo"),
                },
                None
            )
            .unwrap(),
            vec!["1".to_string(), "4".to_string(), "5".to_string()]
        );
        // A project-level check matches any release from the
        // project, whatever the package — including a stored
        // project-level action.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "release",
                ActionShape::ReleaseSource {
                    source_project: "home:alice",
                    source_package: None,
                },
                None
            )
            .unwrap(),
            vec![
                "1".to_string(),
                "2".to_string(),
                "4".to_string(),
                "5".to_string()
            ]
        );
        // The same mixed request does count for the source its
        // release action actually names.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "release",
                ActionShape::ReleaseSource {
                    source_project: "home:other",
                    source_package: Some("foo"),
                },
                None
            )
            .unwrap(),
            vec!["3".to_string(), "4".to_string()]
        );
    }

    #[test]
    fn parse_request_ids_for_action_filters_release_project() {
        let body = "<collection matches=\"3\"><request id=\"1\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Leap:15.6:Update\" /></action><state name=\"new\" /></request><request id=\"2\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"3\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Leap:15.5:Update\" /></action><state name=\"new\" /></request></collection>";
        // The server's incident identity includes the release project:
        // only the same one counts for a filing that names one —
        // request 3 names a different explicit project, so presence
        // alone never matches it. A filing without a release project
        // matches only a stored action with no release project:
        // requests 1 and 3 carry one, so they are different
        // incidents, not duplicates to supersede.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_incident",
                ActionShape::ReleaseProject(Some("openSUSE:Leap:15.6:Update")),
                None
            )
            .unwrap(),
            vec!["1".to_string()]
        );
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_incident",
                ActionShape::ReleaseProject(None),
                None
            )
            .unwrap(),
            vec!["2".to_string()]
        );
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_incident",
                ActionShape::ReleaseProject(Some("openSUSE:Leap:15.5:Update")),
                None
            )
            .unwrap(),
            vec!["3".to_string()]
        );
    }

    #[test]
    fn parse_request_ids_for_action_matches_release_prefix_family() {
        let body = "<collection matches=\"5\"><request id=\"1\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"2\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.19707\" /></action><state name=\"new\" /></request><request id=\"3\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"bar.19707\" /></action><state name=\"new\" /></request><request id=\"4\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foobar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foobar\" /></action><state name=\"new\" /></request><request id=\"5\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /></action><state name=\"new\" /></request></collection>";
        // The server refuses a release on the exact target and, for
        // a non-patchinfo source, on the target's prefix family:
        // `foo` and `foo.19707` count, `bar.19707` is another
        // family, `foobar` only shares the prefix without the dot
        // boundary, and a target-less action cannot be verified as
        // the same release.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo",
                    prefix_family: true,
                },
                None
            )
            .unwrap(),
            vec!["1".to_string(), "2".to_string()]
        );
        // A patchinfo source refuses on the exact target only: the
        // prefixed release does not count.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo",
                    prefix_family: false,
                },
                None
            )
            .unwrap(),
            vec!["1".to_string()]
        );
    }

    #[test]
    fn parse_request_ids_for_action_matches_release_prefix_family_numeric_suffix_only() {
        let body = "<collection matches=\"8\"><request id=\"1\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.bar\" /></action><state name=\"new\" /></request><request id=\"2\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.bar.19707\" /></action><state name=\"new\" /></request><request id=\"3\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.qux.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.qux\" /></action><state name=\"new\" /></request><request id=\"4\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"5\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.bar.19708\" /></action><state name=\"new\" /></request><request id=\"6\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"fooxbar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"fooxbar.1\" /></action><state name=\"new\" /></request><request id=\"7\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo_bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo_bar.1\" /></action><state name=\"new\" /></request><request id=\"8\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foobar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foobar.1\" /></action><state name=\"new\" /></request></collection>";
        // Only a numeric last segment is an incident suffix: filing
        // the dotted base `foo.bar` blocks on its own family
        // (`foo.bar`, `foo.bar.19707`, `foo.bar.19708`), not on the
        // sibling `foo.qux` or the bare stem `foo`.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo.bar",
                    prefix_family: true,
                },
                None
            )
            .unwrap(),
            vec!["1".to_string(), "2".to_string(), "5".to_string()]
        );
        // The same family from the suffixed side: filing
        // `foo.bar.19707` strips the incident number, so the other
        // incident counts and the sibling does not. The plain base
        // does not: the family test is one-directional — an open
        // release counts when it starts with the prefix plus `.`,
        // and the bare `foo.bar` has nothing after the prefix. The
        // server reads it the same way (`like 'foo.bar.%'`).
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo.bar.19707",
                    prefix_family: true,
                },
                None
            )
            .unwrap(),
            vec!["2".to_string(), "5".to_string()]
        );
        // A plain target keeps the server's wider family: filing
        // `foo` blocks on every dotted `foo.*` release.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo",
                    prefix_family: true,
                },
                None
            )
            .unwrap(),
            vec![
                "1".to_string(),
                "2".to_string(),
                "3".to_string(),
                "4".to_string(),
                "5".to_string()
            ]
        );
        // The server's `like '<prefix>.%'` treats `_` in the prefix
        // as a one-character wildcard: filing `foo_bar` blocks on
        // `fooxbar.1` as well as `foo_bar.1`, but not on `foobar.1`.
        // `_` matches `.` too, so the dotted `foo.bar.19707` and
        // `foo.bar.19708` count for `foo_bar` as well — the server
        // reads the same pattern.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo_bar",
                    prefix_family: true,
                },
                None
            )
            .unwrap(),
            vec![
                "2".to_string(),
                "5".to_string(),
                "6".to_string(),
                "7".to_string()
            ]
        );
    }

    #[test]
    fn parse_request_ids_with_targets_names_the_matched_target_package() {
        let body = "<collection matches=\"2\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.19707\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"bar.19707\" /></action><state name=\"new\" /></request></collection>";
        // The refusal names the matched family member, not the
        // filing target: the blocking request's target is
        // `foo.19707`, and the other family's release is not listed.
        assert_eq!(
            parse_request_ids_with_targets(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo",
                    prefix_family: true,
                },
            )
            .unwrap(),
            vec![("1399001".to_string(), Some("foo.19707".to_string()))]
        );
    }

    #[test]
    fn parse_request_ids_with_targets_names_target_of_second_action_in_multi_action_request() {
        // A request with two maintenance_release actions (one per
        // source package, as file_maintenance_release files them):
        // the first action targets another family, the second
        // matches — the naming scan must reach the second action,
        // not panic on the first.
        let body = "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"bar.19707\" /></action><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.19707\" /></action><state name=\"new\" /></request></collection>";
        assert_eq!(
            parse_request_ids_with_targets(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo",
                    prefix_family: true,
                },
            )
            .unwrap(),
            vec![("1399001".to_string(), Some("foo.19707".to_string()))]
        );
        // The id-only parse agrees: the same request blocks.
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_release",
                ActionShape::MaintenanceReleaseTarget {
                    target_package: "foo",
                    prefix_family: true,
                },
                None
            )
            .unwrap(),
            vec!["1399001".to_string()]
        );
    }

    #[test]
    fn parse_request_ids_for_action_blocks_targetless_action_for_release_project() {
        // A self-closing incident action has no target to read: it
        // blocks, fail-closed, even when a release project is expected.
        let body = "<collection matches=\"1\"><request id=\"7\" creator=\"alice\"><action type=\"maintenance_incident\" /></request></collection>";
        assert_eq!(
            parse_request_ids_for_action(
                body,
                "maintenance_incident",
                ActionShape::ReleaseProject(Some("openSUSE:Leap:15.6:Update")),
                None
            )
            .unwrap(),
            vec!["7".to_string()]
        );
    }

    #[test]
    fn parse_request_ids_for_action_rejects_truncated_matching_action() {
        // A type-matching action without a close tag is malformed:
        // the parse fails instead of the id slipping past the dedup
        // as a duplicate — the caller reports an unexpected response,
        // not "already targets".
        let body = "<collection matches=\"1\"><request id=\"7\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" package=\"foo\" /></request></collection>";
        assert!(parse_request_ids_for_action(body, "delete", ActionShape::Any, None).is_none());
    }

    #[test]
    fn parse_request_ids_for_action_rejects_unterminated_action_tag() {
        // An action tag with no closing `>` is truncated: malformed,
        // not a match.
        let body = "<collection matches=\"1\"><request id=\"7\" creator=\"alice\"><action type=\"delete\"</request></collection>";
        assert!(parse_request_ids_for_action(body, "delete", ActionShape::Any, None).is_none());
    }

    #[test]
    fn parse_request_ids_for_action_rejects_bare_action_tag_at_end() {
        // The request ends with a bare `<action`: truncated —
        // malformed, not a match.
        let body = "<collection matches=\"1\"><request id=\"7\" creator=\"alice\"><action</request></collection>";
        assert!(parse_request_ids_for_action(body, "delete", ActionShape::Any, None).is_none());
    }

    #[test]
    fn parse_request_ids_for_action_empty_when_no_match() {
        let body = "<collection matches=\"1\"><request id=\"1\" creator=\"alice\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>";
        assert_eq!(
            parse_request_ids_for_action(body, "maintenance_incident", ActionShape::Any, None)
                .unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn parse_request_ids_for_action_rejects_malformed() {
        assert!(
            parse_request_ids_for_action("not xml", "submit", ActionShape::Any, None).is_none()
        );
        // The count says there are requests but none parsed: the
        // server changed shape, and an empty list would let a filing
        // dedup pass.
        assert!(
            parse_request_ids_for_action(
                "<collection matches=\"1\"><request /></collection>",
                "submit",
                ActionShape::Any,
                None
            )
            .is_none()
        );
    }

    #[test]
    fn tag_attr_reads_quoted_values_and_respects_boundaries() {
        assert_eq!(
            tag_attr("<package project=\"foo\" package='bar' />", "project").unwrap(),
            "foo".to_string()
        );
        assert_eq!(
            tag_attr("<package project=\"foo\" package='bar' />", "package").unwrap(),
            "bar".to_string()
        );
        // `myproject` does not read as `project`.
        assert!(tag_attr("<package myproject=\"foo\" />", "project").is_none());
        // Unquoted or empty: no value.
        assert!(tag_attr("<package project=foo />", "project").is_none());
        assert!(tag_attr("<package project=\"\" />", "project").is_none());
        assert!(tag_attr("<package />", "project").is_none());
    }

    #[test]
    fn valid_obs_filename_rejects_build_route_leaves() {
        // Under `/build/.../<package>/` these address routes, not
        // files: a download by one of them would return route output
        // as if it were a file.
        for name in [
            "_log",
            "_status",
            "_buildinfo",
            "_history",
            "_jobstatus",
            "_jobhistory",
        ] {
            assert!(!valid_obs_filename(name), "{name} must be rejected");
        }
        assert!(valid_obs_filename("foo-1.0-1.x86_64.rpm"));
        assert!(valid_obs_filename("rpmlint.log"));
    }

    #[test]
    fn valid_obs_filename_for_delete_accepts_server_names() {
        // The delete rule is the server's holding, not the upload
        // rule: one-character names and dotfiles already on the
        // server delete fine.
        assert!(valid_obs_filename_for_delete("a"));
        assert!(valid_obs_filename_for_delete(".gitignore"));
        assert!(valid_obs_filename_for_delete("foo.spec"));
        assert!(!valid_obs_filename_for_delete(""));
        assert!(!valid_obs_filename_for_delete("a/b"));
        assert!(!valid_obs_filename_for_delete("../x"));
        assert!(!valid_obs_filename_for_delete("."));
        assert!(!valid_obs_filename_for_delete(".."));
    }

    #[test]
    fn parse_obsinfo_commit_reads_the_commit_line() {
        let body = "mtime: 1763900000\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://code.opensuse.org/foo\nrevision: main\n";
        assert_eq!(
            parse_obsinfo_commit(body),
            Some("abcdef1234567890abcdef1234567890abcdef12".to_string())
        );
        assert_eq!(parse_obsinfo_commit("mtime: 1\n"), None);
    }

    #[test]
    fn parse_obsinfo_scmsync_reads_url_and_revision() {
        // The live libstrophe shape: the revision is a commit SHA.
        let body = "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/xmpp/libstrophe\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n";
        assert_eq!(
            parse_obsinfo_scmsync(body),
            Some(
                "https://src.opensuse.org/xmpp/libstrophe#345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2"
                    .to_string()
            )
        );
        // Missing or empty either key is None, never a half URL.
        assert_eq!(
            parse_obsinfo_scmsync("url: https://example.com/foo\n"),
            None
        );
        assert_eq!(parse_obsinfo_scmsync("revision: main\n"), None);
        assert_eq!(parse_obsinfo_scmsync("url: \nrevision: main\n"), None);
        assert_eq!(
            parse_obsinfo_scmsync("url: https://example.com/foo\nrevision: \n"),
            None
        );
        // Whitespace around keys and values is trimmed; CRLF line
        // endings are fine; a commit-only body carries no scmsync.
        assert_eq!(
            parse_obsinfo_scmsync("  url : https://example.com/foo \r\n revision : main \r\n"),
            Some("https://example.com/foo#main".to_string())
        );
        assert_eq!(
            parse_obsinfo_scmsync("commit: abcdef1234567890abcdef1234567890abcdef12\n"),
            None
        );
        // A duplicated key keeps the first value, like the
        // `commit:` reader.
        assert_eq!(
            parse_obsinfo_scmsync(
                "url: https://example.com/first\nurl: https://example.com/second\nrevision: main\n"
            ),
            Some("https://example.com/first#main".to_string())
        );
    }

    #[test]
    fn parse_obsinfo_tracking_branch_reads_the_tracked_branch() {
        // The live SLFO shape: the revision pins a commit, and the
        // trackingbranch line names the branch it tracks.
        let body = "url: https://src.opensuse.org/pool/systemd\nrevision: a5cf6407a4e1ca631bbb66f0b14e63b74f925f6e30cd40996ceb16a049d93dd6\ntrackingbranch: slfo-1.2\n";
        assert_eq!(
            parse_obsinfo_tracking_branch(body),
            Some("slfo-1.2".to_string())
        );
        assert_eq!(
            parse_obsinfo_tracking_branch("url: https://example.com/foo\n"),
            None
        );
        assert_eq!(parse_obsinfo_tracking_branch("trackingbranch: \n"), None);
        // First wins, like the `commit:` reader.
        assert_eq!(
            parse_obsinfo_tracking_branch("trackingbranch: slfo-1.2\ntrackingbranch: slfo-1.3\n"),
            Some("slfo-1.2".to_string())
        );
    }

    #[test]
    fn parse_obsinfo_revision_reads_a_branch_name_and_a_pinned_sha() {
        // The plain branch-tracking shape: the revision names the
        // branch, and there is no trackingbranch line.
        let body = "mtime: 1\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://example.com/foo\nrevision: main\n";
        assert_eq!(parse_obsinfo_revision(body), Some("main".to_string()));
        // The pinned-revision shape: the revision is a full SHA.
        let body = "url: https://src.opensuse.org/pool/systemd\nrevision: a5cf6407a4e1ca631bbb66f0b14e63b74f925f6e30cd40996ceb16a049d93dd6\ntrackingbranch: slfo-1.2\n";
        assert_eq!(
            parse_obsinfo_revision(body),
            Some("a5cf6407a4e1ca631bbb66f0b14e63b74f925f6e30cd40996ceb16a049d93dd6".to_string())
        );
        assert_eq!(
            parse_obsinfo_revision("url: https://example.com/foo\n"),
            None
        );
        assert_eq!(parse_obsinfo_revision("revision: \n"), None);
        // First wins, even when the first value is empty.
        assert_eq!(parse_obsinfo_revision("revision: \nrevision: main\n"), None);
    }

    #[test]
    fn parse_obsinfo_project_scmsync_reads_the_project_repo() {
        // The live perl shape: the package repo and the project repo.
        let body = "mtime: 1794059301\ncommit: abc\nurl: https://src.opensuse.org/perl/perl-Mojolicious\nrevision: abc\nprojectscmsync: https://src.opensuse.org/perl/_ObsPrj\n";
        assert_eq!(
            parse_obsinfo_project_scmsync(body),
            Some("https://src.opensuse.org/perl/_ObsPrj".to_string())
        );
        assert_eq!(
            parse_obsinfo_project_scmsync("url: https://example.com/foo\n"),
            None
        );
        // A blank value reads as absent, never as an empty repo.
        assert_eq!(parse_obsinfo_project_scmsync("projectscmsync: \n"), None);
        // A duplicated key keeps the first value, even when it is empty.
        assert_eq!(
            parse_obsinfo_project_scmsync(
                "projectscmsync: \nprojectscmsync: https://example.com/second\n"
            ),
            None
        );
        assert_eq!(
            parse_obsinfo_project_scmsync(
                "projectscmsync: https://example.com/first\nprojectscmsync: https://example.com/second\n"
            ),
            Some("https://example.com/first".to_string())
        );
    }

    #[test]
    fn elements_ignores_elements_hidden_in_comments_and_cdata() {
        // The descendant extraction reads through the shared child
        // walk: a `<person>` inside a comment or a CDATA section is
        // opaque text, never an element.
        let block = "<!-- <person userid=\"hidden\" role=\"maintainer\"/> --><person userid=\"alice\" role=\"maintainer\"/>";
        let found = elements(block, "person").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, " userid=\"alice\" role=\"maintainer\"/");
        assert_eq!(found[0].1, "");
        let block = "<![CDATA[<person userid=\"hidden\" role=\"maintainer\"/>]]><person userid=\"alice\" role=\"maintainer\"/>";
        let found = elements(block, "person").unwrap();
        assert_eq!(found.len(), 1);
        // A match nested in another element is still found, with its
        // inner text intact.
        let block = "<wrapper><person userid=\"bob\" role=\"reviewer\">note</person></wrapper>";
        let found = elements(block, "person").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, "note");
    }

    #[test]
    fn elements_reads_nested_same_name_elements_whole() {
        // The shared walk counts nesting, so a match nested in a
        // match reads as one whole element instead of truncating at
        // the first close tag.
        let block = "<devel project=\"a\"><devel project=\"b\"/></devel>";
        let found = elements(block, "devel").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, "<devel project=\"b\"/>");
    }

    #[test]
    fn meta_envelope_reads_a_nested_element_of_the_roots_name_whole() {
        // The close is the root's own: a nested element of the same
        // name does not end the document, and a close tag inside a
        // comment is not a close at all.
        let (tag, inner) = meta_envelope(
            "<project name=\"p\"><project name=\"x\"><foo>y</foo></project></project>",
            "project",
        )
        .unwrap();
        assert_eq!(tag, " name=\"p\"");
        assert_eq!(inner, "<project name=\"x\"><foo>y</foo></project>");
        let (_, inner) = meta_envelope(
            "<project name=\"p\"><!-- </project> --><title>t</title></project>",
            "project",
        )
        .unwrap();
        assert_eq!(inner, "<!-- </project> --><title>t</title>");
        // An unclosed root is still malformed, not a shorter inner.
        assert!(meta_envelope("<project name=\"p\"><title>t</title>", "project").is_err());
        // A `>` inside a quoted attribute value does not end the
        // opening tag, and nothing may follow a self-closing root.
        let (tag, inner) = meta_envelope(
            "<project name=\"a>b\"><title>t</title></project>",
            "project",
        )
        .unwrap();
        assert_eq!(tag, " name=\"a>b\"");
        assert_eq!(inner, "<title>t</title>");
        assert!(meta_envelope("<project/>junk", "project").is_err());
        assert!(meta_envelope("<project / >", "project").is_err());
    }

    #[test]
    fn filter_history_refuses_a_sha_range() {
        // A SHA is not a range bound either: the shared refusal
        // names the history range, like the `?rev=` leaves name
        // the pin.
        let entries = vec![HistoryEntry {
            rev: 1,
            vrev: 1,
            srcmd5: None,
            version: None,
            time: None,
            user: None,
            comment: None,
            request_id: None,
        }];
        let range = RevisionRange {
            from: Some(RevisionSpec::Sha("a".repeat(40))),
            to: None,
        };
        let err = filter_history(entries, &range).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains(
            "a git SHA is not an OBS revision: a history range names revision numbers or md5s"
        ));
    }

    #[test]
    fn production_obs_base_matches_the_canonical_url() {
        assert!(is_production_obs_base("https://api.opensuse.org"));
    }

    #[test]
    fn production_obs_base_matches_case_and_default_port_variants() {
        assert!(is_production_obs_base("https://API.OPENSUSE.ORG"));
        assert!(is_production_obs_base("HTTPS://api.opensuse.org"));
        assert!(is_production_obs_base("https://api.opensuse.org:443"));
        assert!(is_production_obs_base("https://api.opensuse.org/"));
    }

    #[test]
    fn production_obs_base_rejects_other_hosts_ports_and_schemes() {
        assert!(!is_production_obs_base("https://api.opensuse.org:8443"));
        assert!(!is_production_obs_base("https://api.opensuse.org:80"));
        assert!(!is_production_obs_base("http://api.opensuse.org"));
        assert!(!is_production_obs_base("https://api.example.com"));
        assert!(!is_production_obs_base("https://api.example.com:443"));
        assert!(!is_production_obs_base("api.opensuse.org"));
        // A fragment/query or encoded @ is not userinfo:
        // the real host is the one before it.
        assert!(!is_production_obs_base(
            "https://api.example.com#@api.opensuse.org"
        ));
        assert!(!is_production_obs_base(
            "https://api.example.com?@api.opensuse.org"
        ));
        assert!(!is_production_obs_base(
            "https://api.example.com%40api.opensuse.org"
        ));
    }
}
