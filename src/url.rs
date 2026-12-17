//! The single URL builder.
//!
//! There is exactly one place that builds URLs, and one encoder per
//! context: path segments and query values are encoded differently, because
//! `+` means a space in a query value but is literal in a path segment,
//! and `/` in a path segment would change the path structure. Encoding is
//! a property of the builder, never of each caller remembering to encode.
//!
//! Rules (from the design doc):
//! - Path segments are encoded with an empty safe set except `:` (the OBS
//!   `project:package` separator) — `/` is always encoded, never passed
//!   through, and segments are never stripped or trimmed.
//! - Query values use the query encoder, where `+` is encoded (`%2B`)
//!   because a query string decodes `+` as a space.
//! - No raw-string query path: query pairs go through the encoder.

use crate::error::{ErrorKind, GeectlError};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

/// Bytes percent-encoding encodes in a path segment: everything
/// non-alphanumeric except `-_.~:` — the OBS `project:package` separator
/// is legal in a segment, and `/` is always encoded, never a second element.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b':');

/// Percent-encode a path segment. Alphanumerics and `-_.~:` pass through;
/// everything else (including `/`) is percent-encoded per byte.
pub fn encode_path_segment(segment: &str) -> String {
    utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Bytes percent-encoding encodes in a query value: everything
/// non-alphanumeric except `-_.~` — `+` is encoded because a query
/// string decodes it as a space, and a space is `%20`, never `+`:
/// the server reads the raw query string, not a form body.
const QUERY_VALUE_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Percent-encode a query value. Alphanumerics and `-_.~` pass through;
/// everything else (including `+`, which a query string decodes as a
/// space) is percent-encoded per byte.
pub fn encode_query_value(value: &str) -> String {
    utf8_percent_encode(value, QUERY_VALUE_ENCODE_SET).to_string()
}

/// A URL built from a base, path segments, and query pairs. Segments are
/// appended in order, each encoded as one element; query pairs are encoded
/// as `name=value`. The base is used verbatim (it is a constant, not
/// caller input); only segments and query values are encoded. The base
/// must be `https://` (enforced in `new`).
#[derive(Debug, Clone)]
pub struct UrlBuilder {
    base: String,
    segments: Vec<String>,
    query: Vec<(String, String)>,
}

impl UrlBuilder {
    /// Create a builder for `base`. The base must be `https://` with a
    /// host: an `http://` base would send credentials in cleartext,
    /// and a hostless `https://` names no server, so both fail fast
    /// here instead of at the first request.
    pub fn new(base: impl Into<String>) -> Result<Self, GeectlError> {
        let base = base.into();
        // The base must be `https://` with a host: an `http://` base
        // would send credentials in cleartext, and a hostless
        // `https://` names no server, so both fail fast here instead
        // of at the first request. The scheme is checked on the raw
        // input below — the `url` crate strips tab, newline, and
        // carriage return anywhere, so `ht\ttps://host` would
        // otherwise read as an https base while the raw spelling
        // names no https URL (the same normalization gap as
        // `split_api_url`); case-insensitive, so `HTTPS://` is the
        // same base. The `url` crate judges the host and port —
        // including the empty-authority check, since it reads
        // `https:///path` as a host named `path` — and the base
        // itself is still used verbatim when building.
        let (scheme, authority) = match base.split_once("://") {
            Some((scheme, rest)) => (scheme, rest.split(['/', '?', '#']).next().unwrap_or("")),
            None => ("", ""),
        };
        if authority.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "URL base must have a host",
            ));
        }
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "URL base must use https://",
            ));
        }
        // The raw authority must carry no character the `url` crate
        // normalizes away (see `raw_authority_has_ignored_characters`):
        // the base is used verbatim when building, so
        // `https://api.open\tsuse.org` would otherwise build requests
        // against a host the raw spelling does not name.
        if raw_authority_has_ignored_characters(authority) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "URL base authority must not contain a tab, newline, carriage return, backslash, or leading/trailing control character or space",
            ));
        }
        let parsed = url::Url::parse(&base)
            .map_err(|_| GeectlError::new(ErrorKind::InvalidInput, "URL base must use https://"))?;
        if parsed.scheme() != "https" {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "URL base must use https://",
            ));
        }
        if parsed.host_str().is_none_or(|h| h.is_empty()) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "URL base must have a host",
            ));
        }
        Ok(UrlBuilder {
            base,
            segments: Vec::new(),
            query: Vec::new(),
        })
    }

    /// Append one path segment. The segment is encoded as exactly one
    /// element: a `/` inside it becomes `%2F`, never a second element.
    pub fn segment(mut self, segment: &str) -> Self {
        self.segments.push(encode_path_segment(segment));
        self
    }

    /// Append one query pair.
    pub fn query(mut self, name: &str, value: &str) -> Self {
        self.query
            .push((encode_query_value(name), encode_query_value(value)));
        self
    }

    /// Build the URL string.
    pub fn build(self) -> String {
        let mut url = self.base;
        for (i, segment) in self.segments.into_iter().enumerate() {
            // Reuse only the base's trailing slash, so an empty segment stays one.
            if i > 0 || !url.ends_with('/') {
                url.push('/');
            }
            url.push_str(&segment);
        }
        if !self.query.is_empty() {
            url.push('?');
            for (i, (name, value)) in self.query.iter().enumerate() {
                if i > 0 {
                    url.push('&');
                }
                url.push_str(name);
                url.push('=');
                url.push_str(value);
            }
        }
        url
    }
}

/// Drop the `/` the `url` crate adds for an empty path, when the
/// input carried no path: `https://example.com` sanitizes to
/// `https://example.com`, not `https://example.com/`. A path, query,
/// or fragment in the input keeps the serialized form as-is.
fn without_serialized_empty_path(original: &str, serialized: String) -> String {
    let Some(after_scheme) = original.split_once("://").map(|(_, rest)| rest) else {
        return serialized;
    };
    // The input has a path when a `/` comes before any `?` or `#`.
    if let Some(first) = after_scheme.find(['/', '?', '#']) {
        if after_scheme.as_bytes()[first] == b'/' {
            return serialized;
        }
    }
    // The serialized form put the empty path's `/` right after the
    // authority; drop exactly that one.
    let Some(scheme_end) = serialized.find("://") else {
        return serialized;
    };
    let after = &serialized[scheme_end + 3..];
    // Remove the slash only when it is the serialized empty path:
    // the first `/` after the authority, before any `?` or `#`. A
    // non-special scheme serializes `ssh://host?next=/a` with no
    // empty-path slash, so the first `/` there belongs to the query
    // and must stay.
    let Some(first) = after.find(['/', '?', '#']) else {
        return serialized;
    };
    if after.as_bytes()[first] != b'/' {
        return serialized;
    }
    let cut = scheme_end + 3 + first;
    let mut out = serialized;
    out.remove(cut);
    out
}

/// Whether a raw authority carries a character the `url` crate
/// normalizes away before parsing, so the raw spelling would disagree
/// with the parsed host: tab, newline, or carriage return anywhere
/// (WHATWG strips those), a backslash (WHATWG reads it as `/` for
/// special schemes, so the authority ends at the backslash), or a
/// leading/trailing C0 control or space (WHATWG trims those from the
/// input). Checked on the raw input, before parsing, in every site
/// that reads a parsed host off a raw spelling; `split_api_url`
/// spells the tab/LF/CR and leading/trailing checks inline, with its
/// own backslash check alongside.
pub(crate) fn raw_authority_has_ignored_characters(authority: &str) -> bool {
    authority.contains(['\t', '\n', '\r', '\\'])
        || authority.bytes().next().is_some_and(|b| b <= b' ')
        || authority.bytes().last().is_some_and(|b| b <= b' ')
}

/// Strip any userinfo (`user:pass@`) from a URL before it is used in an
/// error context, and redact the values of credential-named query
/// parameters (`scm_token`, `token`, ...). A URL with embedded
/// credentials must never leak into an error message, a log, or
/// stdout — the context names the resource, not the credential.
/// Display paths must not use this helper — see
/// `sanitize_url_for_display`, which keeps the username.
///
/// Public so the live-test harness strips userinfo the same way before
/// printing a URL.
pub fn sanitize_url_for_error(url: &str) -> String {
    let stripped = if url.contains("://") {
        match url::Url::parse(url) {
            Ok(mut parsed) => {
                // The setters fail on an opaque URL
                // (`custom:path://user@host`): its userinfo cannot be
                // removed through the parsed form, so fall back to
                // the raw strip — silently keeping the credential is
                // never an option.
                if parsed.set_username("").is_err() || parsed.set_password(None).is_err() {
                    strip_scheme_userinfo(url)
                } else {
                    without_serialized_empty_path(url, parsed.to_string())
                }
            }
            // A scheme URL the library cannot parse (a malformed
            // port, an unclosed bracket) still goes through the
            // string strip below, so a credential in it never
            // reaches an error message.
            Err(_) => strip_scheme_userinfo(url),
        }
    } else {
        // A special-scheme URL spelled with one slash
        // (`https:/user@host/...`, which WHATWG still reads as a
        // scheme URL) never reaches the `://` branch above, and the
        // scp strip below never looks past the first `/` - so its
        // userinfo would pass through unstripped. Strip it first;
        // anything without a `scheme:/` prefix passes through
        // unchanged, so scp-like remotes and local paths keep
        // their existing handling below.
        let url = strip_single_slash_scheme_userinfo(url);
        // A one-letter scheme is a Windows drive path (`C:/...`),
        // not a URL: the strip above already leaves it alone, but
        // the remote parse below would read it as an scp-like SSH
        // remote with a lowercased one-letter host on Linux, while
        // on Windows the library reads it as a drive path - so the
        // Ssh reconstruction would rewrite it on one platform and
        // not the other. It passes through unchanged, so the error
        // spelling is the same everywhere. This is the same
        // one-letter exclusion the strip above and the display
        // helper apply.
        if has_one_letter_scheme(&url) {
            url
        } else {
            match crate::remote_url::parse_remote_url(&url) {
                Some(remote) if remote.scheme == crate::remote_url::RemoteScheme::Ssh => {
                    let host = remote.host.unwrap_or_default();
                    let host = if host.contains(':') {
                        format!("[{host}]")
                    } else {
                        host
                    };
                    format!("{host}:{}", remote.path)
                }
                _ => strip_scp_like_user(&url),
            }
        }
    };
    redact_credential_query_values(&stripped)
}

/// Byte offset of the authority in the text after `scheme://`:
/// WHATWG ignores leading `/` (and `\`, for a special scheme)
/// before the authority, so `https:///user@host` names the
/// authority `user@host`, not an empty one — a raw strip that
/// bounds the authority at the first `/` inspects nothing and
/// keeps the credential. A non-special scheme does not ignore
/// them: a `/` there ends the (empty) authority and the text after
/// it is path data, so nothing is skipped. Shared by the raw strips
/// in both sanitizers and `strip_url_userinfo`, so the three cannot
/// drift into disagreeing about an extra slash.
pub(crate) fn authority_start(scheme: &str, after_scheme: &str) -> usize {
    if is_special_scheme(scheme) {
        after_scheme.len() - after_scheme.trim_start_matches(['/', '\\']).len()
    } else {
        0
    }
}

/// Strip userinfo from a scheme URL the `url` crate cannot parse:
/// the authority ends at the first `/`, `?`, or `#`, and userinfo
/// ends at the LAST `@` in it (RFC 3986 — a password may itself
/// contain `@`). The authority starts past any separators WHATWG
/// ignores after `://` (see `authority_start`): `https:///user@host`
/// names the authority `user@host`, not an empty one. Well-formed
/// URLs never reach this; the library strips their userinfo.
fn strip_scheme_userinfo(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after_scheme = scheme_end + 3;
    let start = authority_start(&url[..scheme_end], &url[after_scheme..]);
    let rest = &url[after_scheme + start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => {
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..after_scheme + start]);
            out.push_str(&rest[at + 1..]);
            out
        }
        None => url.to_string(),
    }
}
/// Whether `scheme` is a WHATWG special scheme (`http`, `https`,
/// `ws`, `wss`, `ftp`, `file`): only those read a single `/` after
/// the scheme as the authority slashes, so only those can carry
/// userinfo in a `scheme:/user@host/...` spelling. The comparison
/// ignores the characters WHATWG normalizes away in a scheme (tab,
/// newline, carriage return anywhere; a leading/trailing C0 control
/// or space), so a smuggled spelling cannot dodge the check; the
/// input itself is never rewritten, only compared.
fn is_special_scheme(scheme: &str) -> bool {
    let cleaned: String = scheme
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let cleaned = cleaned.trim_matches(|c: char| c <= ' ');
    ["http", "https", "ws", "wss", "ftp", "file"]
        .iter()
        .any(|special| cleaned.eq_ignore_ascii_case(special))
}

/// Whether `url` spells a one-letter scheme (`C:/...`): a
/// Windows drive path, not a URL. The check is shared by the
/// sanitize path and both single-slash strips, so the three cannot
/// drift into disagreeing about a drive path.
fn has_one_letter_scheme(url: &str) -> bool {
    url.find(':')
        .is_some_and(|colon| url[..colon].chars().count() == 1)
}

/// Strip userinfo from a URL spelled with a single slash
/// (`https:/user:pass@host/...`), with no slash
/// (`https:user:pass@host/...`), or with backslashes
/// (`https:\user:pass@host/...`) for a special scheme: the `://`
/// branch in `sanitize_url_for_error` never sees the spelling, and
/// the scp strip never looks past the first `/`, so its userinfo
/// would pass through unstripped. A one-letter scheme is a Windows drive path
/// (`C:/...`), not a URL, so it never strips. A special scheme
/// reads the segment as an authority, so any userinfo in it strips;
/// any other scheme reads it as a path, so only a `user:pass@`
/// spelling - a colon before the userinfo separator - strips, and a
/// bare `user@` stays (it is path data, as in `ssh:/user@host/...`).
/// The segment ends at the first `/`, `?`, or `#`, and userinfo ends
/// at the LAST `@` in it, as in `strip_scheme_userinfo`.
fn strip_single_slash_scheme_userinfo(url: &str) -> String {
    let Some(colon) = url.find(':') else {
        return url.to_string();
    };
    if has_one_letter_scheme(url) {
        return url.to_string();
    }
    let scheme = &url[..colon];
    let rest = &url[colon + 1..];
    // For a special scheme WHATWG reads a backslash as a slash, so
    // leading backslashes count as the authority slashes too
    // (`https:\user@host` carries userinfo); for any other scheme a
    // backslash is path data and only `/` counts. With no slashes at
    // all a special scheme still reads `scheme:user@host` as an
    // authority URL, while any other scheme reads it as an opaque
    // path — so only the special spelling proceeds.
    let special = is_special_scheme(scheme);
    let slashes = if special {
        rest.len() - rest.trim_start_matches(['/', '\\']).len()
    } else {
        rest.len() - rest.trim_start_matches('/').len()
    };
    if slashes == 0 && !special {
        return url.to_string();
    }
    let after_slashes = &rest[slashes..];
    let authority_end = after_slashes
        .find(['/', '?', '#'])
        .unwrap_or(after_slashes.len());
    let segment = &after_slashes[..authority_end];
    let Some(at) = segment.rfind('@') else {
        return url.to_string();
    };
    if !is_special_scheme(scheme) && !segment[..at].contains(':') {
        return url.to_string();
    }
    let mut out = String::with_capacity(url.len());
    out.push_str(&url[..colon + 1 + slashes]);
    out.push_str(&after_slashes[at + 1..]);
    out
}

/// Strip only the password from a URL spelled with a single slash
/// (`https:/user:pass@host/...` becomes `https:/user@host/...`), with
/// no slash, or with backslashes for a special scheme: the display
/// counterpart of `strip_single_slash_scheme_userinfo`.
/// Only a `user:pass@` spelling strips - the inner logic already
/// keeps a bare username - and a one-letter scheme is a Windows
/// drive path (`C:/...`), not a URL, so it never strips. The
/// empty-username rule matches `strip_scheme_password`: an empty
/// username drops the whole userinfo rather than leaving a
/// dangling `@`.
fn strip_single_slash_scheme_password(url: &str) -> String {
    let Some(colon) = url.find(':') else {
        return url.to_string();
    };
    if has_one_letter_scheme(url) {
        return url.to_string();
    }
    let rest = &url[colon + 1..];
    // As in `strip_single_slash_scheme_userinfo`: a backslash
    // counts as a slash, and no slash at all still carries
    // userinfo, for a special scheme only.
    let special = is_special_scheme(&url[..colon]);
    let slashes = if special {
        rest.len() - rest.trim_start_matches(['/', '\\']).len()
    } else {
        rest.len() - rest.trim_start_matches('/').len()
    };
    if slashes == 0 && !special {
        return url.to_string();
    }
    let after_slashes = &rest[slashes..];
    let authority_end = after_slashes
        .find(['/', '?', '#'])
        .unwrap_or(after_slashes.len());
    match after_slashes[..authority_end].rfind('@') {
        Some(at) => match after_slashes[..at].find(':') {
            Some(userinfo_colon) => {
                let mut out = String::with_capacity(url.len());
                out.push_str(&url[..colon + 1 + slashes]);
                if userinfo_colon == 0 {
                    out.push_str(&after_slashes[at + 1..]);
                } else {
                    out.push_str(&after_slashes[..userinfo_colon]);
                    out.push_str(&after_slashes[at..]);
                }
                out
            }
            None => {
                if at == 0 {
                    let mut out = String::with_capacity(url.len());
                    out.push_str(&url[..colon + 1 + slashes]);
                    out.push_str(&after_slashes[at + 1..]);
                    out
                } else {
                    url.to_string()
                }
            }
        },
        None => url.to_string(),
    }
}

/// The user of an scp-like `user@host:path` URL, stripped; anything
/// else passes through unchanged. The `:` must come after the `@`
/// with no `/` before it, so a local path or a `host:port` never
/// loses a segment.
fn strip_scp_like_user(url: &str) -> String {
    let Some(colon) = url.find(':') else {
        return url.to_string();
    };
    let before = &url[..colon];
    if before.contains('/') || before.is_empty() {
        return url.to_string();
    }
    match before.rfind('@') {
        Some(at) => url[at + 1..].to_string(),
        None => url.to_string(),
    }
}

/// Strip only the password from a URL for display (clone URLs in
/// `repo-show` output and branch results): `user:pass@host` becomes
/// `user@host`, and a bare username (`git@host`) is kept — an SSH user
/// name is not a credential, and dropping it makes an `ssh://` clone
/// URL unusable (a clone from it authenticates as the local OS user).
/// Credential-named query values are redacted the same way as for
/// error context. This is the display contract, separate from
/// `sanitize_url_for_error`, which strips the whole userinfo: display
/// paths use this helper, error paths use that one, so the two cannot
/// drift into each other.
pub fn sanitize_url_for_display(url: &str) -> String {
    let stripped = if url.contains("://") {
        match url::Url::parse(url) {
            Ok(mut parsed) => {
                // As in `sanitize_url_for_error`: the setter fails on
                // an opaque URL, so a password there cannot be
                // removed through the parsed form — fall back to the
                // raw strip instead of displaying it.
                if parsed.set_password(None).is_err() {
                    strip_scheme_password(url)
                } else {
                    if parsed.username().is_empty() {
                        let _ = parsed.set_username("");
                    }
                    without_serialized_empty_path(url, parsed.to_string())
                }
            }
            // As in `sanitize_url_for_error`: a URL the library
            // cannot parse still goes through the string strip, so
            // a password in it never reaches display output.
            Err(_) => strip_scheme_password(url),
        }
    } else {
        // As in `sanitize_url_for_error`: a URL spelled with one
        // slash still carries a password, and the scp-like forms
        // below have none to strip.
        strip_single_slash_scheme_password(url)
    };
    redact_credential_query_values(&stripped)
}

/// Strip only the password from a scheme URL the `url` crate cannot
/// parse: `user:pass@host` becomes `user@host`, a bare username is
/// kept, and an empty username drops the whole userinfo rather than
/// leaving a dangling `@`. The authority starts past any separators
/// WHATWG ignores after `://` (see `authority_start`), as in
/// `strip_scheme_userinfo`. Well-formed URLs never reach this.
fn strip_scheme_password(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after_scheme = scheme_end + 3;
    let start = authority_start(&url[..scheme_end], &url[after_scheme..]);
    let rest = &url[after_scheme + start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => match rest[..at].find(':') {
            Some(colon) => {
                let mut out = String::with_capacity(url.len());
                out.push_str(&url[..after_scheme + start]);
                if colon == 0 {
                    out.push_str(&rest[at + 1..]);
                } else {
                    out.push_str(&rest[..colon]);
                    out.push_str(&rest[at..]);
                }
                out
            }
            None => {
                if at == 0 {
                    let mut out = String::with_capacity(url.len());
                    out.push_str(&url[..after_scheme + start]);
                    out.push_str(&rest[at + 1..]);
                    out
                } else {
                    url.to_string()
                }
            }
        },
        None => url.to_string(),
    }
}

/// Strip userinfo from every URL-shaped span in free text (git stderr,
/// a log line): a `scheme://user:pass@host/...` in a failure line would
/// otherwise carry the credential into the error message. Each span is
/// sanitized the same way `sanitize_url_for_error` sanitizes a whole
/// URL — userinfo stripped, credential query values redacted — so the
/// rule cannot drift from the whole-URL one. Text with no URL shape
/// passes through unchanged, including a bare `@` outside a URL.
pub fn redact_credentials_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("://") {
        // The scheme is the run of scheme characters before `://`;
        // anything else bounds it (a quote, a space, the line start).
        // `rfind` returns the byte index where the bounding char
        // starts; advance by that char's length, not by one - a
        // multi-byte char (an ellipsis, an accented letter) directly
        // before the scheme would otherwise land the slice
        // mid-char and panic.
        let scheme_start = rest[..pos]
            .char_indices()
            .rev()
            .find(|(_, c)| !c.is_ascii_alphanumeric() && *c != '+' && *c != '-' && *c != '.')
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        // The URL runs to the first whitespace, quote, or angle
        // bracket — the rest is prose, not the URL.
        let url_end = rest[scheme_start..]
            .find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '<' || c == '>')
            .map(|i| scheme_start + i)
            .unwrap_or(rest.len());
        out.push_str(&rest[..scheme_start]);
        out.push_str(&sanitize_url_for_error(&rest[scheme_start..url_end]));
        rest = &rest[url_end..];
    }
    out.push_str(rest);
    out
}

/// Redact the values of credential-named query parameters: the query
/// is part of the URL the debug channel and error messages print, so
/// a secret carried as a query value (the create-token `scm_token`)
/// must read `[redacted]` there, never the value. Non-credential
/// parameters pass through unchanged.
fn redact_credential_query_values(url: &str) -> String {
    let Some(query_start) = url.find('?') else {
        return url.to_string();
    };
    let (head, query) = url.split_at(query_start + 1);
    let query_end = query.find('#').unwrap_or(query.len());
    let (query, tail) = query.split_at(query_end);
    let mut out = String::with_capacity(url.len());
    out.push_str(head);
    for (index, pair) in query.split('&').enumerate() {
        if index > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((name, _)) if is_credential_name(name) => {
                out.push_str(name);
                out.push_str("=[redacted]");
            }
            _ => out.push_str(pair),
        }
    }
    out.push_str(tail);
    out
}

/// The path + query of `url`, with any userinfo stripped (a URL with
/// embedded credentials must never reach a debug line). A URL with
/// no path yields `/`. The scheme and authority are dropped: the
/// host already appears in the startup config line, and the path is
/// the diagnostic.
pub fn url_path(url: &str) -> String {
    let safe = sanitize_url_for_error(url);
    let Ok(parsed) = url::Url::parse(&safe) else {
        return safe;
    };
    let mut out = parsed.path().to_string();
    if let Some(query) = parsed.query() {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = parsed.fragment() {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

/// The name with case, separators, and quoting dropped, so
/// `api_key`, `api.key`, `api key`, and `auth-token` all compare the same.
pub(crate) fn normalize_name(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .filter(|c| *c != '-' && *c != '_' && *c != ' ' && *c != '"' && *c != '\\' && *c != '.')
        .collect()
}

/// True when `name` (an attribute, JSON key, element, or bare
/// `name: value` name, case-insensitive) looks credential-bearing:
/// it contains `user`, `password`, `passwd`, `pwd`, `token`,
/// `secret`, `sessionid`, `apikey`, `authorization`, `accesskey`,
/// or `privatekey` (with `-`, `_`, `.`, and spaces ignored, so
/// `api_key`, `api.key`, `api key`, and `auth-token` all match). The match is
/// `contains`, not equality: `secret_key`, `password_hash`, and
/// `token_value` are credentials too. Over-matching only redacts
/// more, which is the safe direction. Bare `auth` is deliberately
/// not a stem: it would redact every `<author>` name. The match is
/// on the name only; the value is never inspected.
pub(crate) fn is_credential_name(name: &str) -> bool {
    let normalized = normalize_name(name);
    [
        "user",
        "password",
        "passwd",
        "pwd",
        "token",
        "secret",
        "sessionid",
        "apikey",
        "authorization",
        "accesskey",
        "privatekey",
    ]
    .iter()
    .any(|candidate| normalized.contains(candidate))
}

/// Build a request URL from a base, path segments, and query pairs,
/// using the encoders in this module. Segments are encoded as exactly
/// one element each; query pairs as `name=value`.
pub(crate) fn build_url(base: &str, segments: &[&str], query: &[(&str, &str)]) -> String {
    let mut url = base.trim_end_matches('/').to_string();
    for segment in segments {
        url.push('/');
        url.push_str(&encode_path_segment(segment));
    }
    if !query.is_empty() {
        url.push('?');
        for (i, (name, value)) in query.iter().enumerate() {
            if i > 0 {
                url.push('&');
            }
            url.push_str(&encode_query_value(name));
            url.push('=');
            url.push_str(&encode_query_value(value));
        }
    }
    url
}

/// True when `authority` is a bare authority: non-empty, with no path,
/// query, fragment, userinfo, whitespace, or control character, and with
/// a non-empty host. A control character is not whitespace (`\x01`,
/// `\x7f`), so the whitespace check alone lets one through into a base
/// URL that is then string-concatenated into every request URL.
/// The authority ends at the first `/`, `?`, or `#`; an `@` inside it
/// is userinfo, which a base must never carry (credentials belong in
/// `Credentials`, not in the URL). An authority starting with `:` or
/// `[]` carries no host at all. A bracketed host is only a bracketed
/// host if the closing bracket is followed by the end of the authority
/// or a `:port`: without that, `[::1]evil.com` is not a host at all.
/// A `:port`, when present, must be a decimal port number (see
/// `port_is_valid`).
pub(crate) fn is_bare_authority(authority: &str) -> bool {
    // The `url` crate trims leading/trailing whitespace from its
    // input and accepts userinfo, so those are checked on the raw
    // authority first: a base must never carry them. The rest —
    // the host, the bracketed-IPv6 shape, the port — is the
    // library's parse.
    !authority.is_empty()
        && !authority.contains(['/', '?', '#', '@'])
        && !authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        && !authority.starts_with(':')
        && !authority.starts_with("[]")
        && url::Url::parse(&format!("https://{authority}")).is_ok_and(|parsed| {
            parsed.host().is_some()
                && parsed.path() == "/"
                && parsed.query().is_none()
                && parsed.fragment().is_none()
        })
}

/// Validate a bare base URL — scheme plus authority only, no path,
/// query, fragment, or userinfo — and return it with trailing
/// slashes stripped. `what` names the base in the refusal
/// (`scmsync base URL`, `web base URL`): the base is
/// string-concatenated into the URLs built from it, so a path or
/// userinfo in it would corrupt every one. Unlike a Gitea client
/// base, an `http://` base need not be loopback: it names where the
/// OBS backend — or the reader following the link — fetches from,
/// which on a test instance is another name on the shared network.
/// The base carries no credentials, so no loopback restriction
/// applies.
pub(crate) fn validate_bare_base(base: &str, what: &str) -> Result<String, GeectlError> {
    let base = base.trim_end_matches('/');
    let authority = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("{what} must start with https:// (or http:// for a test instance)"),
            )
        })?;
    if !is_bare_authority(authority) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "{what} must be a bare URL (scheme + host, no path, query, fragment, or userinfo)"
            ),
        ));
    }
    Ok(base.to_string())
}

/// Strip what does not change which instance an authority names:
/// userinfo (`user@host`) and the scheme's default port
/// (`:443` for https, `:80` for http). A non-default port is
/// kept — it names a different instance.
pub(crate) fn normalize_authority(authority: &str, scheme: &str) -> String {
    let Ok(parsed) = url::Url::parse(&format!("{scheme}://{authority}")) else {
        return authority.to_string();
    };
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) => domain.to_string(),
        Some(url::Host::Ipv4(addr)) => addr.to_string(),
        Some(url::Host::Ipv6(addr)) => format!("[{addr}]"),
        None => return authority.to_string(),
    };
    match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// Normalize a repo URL the way the scmsync URL parser does, so the
/// prefix search and the parse cannot disagree on what names a
/// repo: strip a `git+` scheme prefix, strip userinfo and the
/// scheme's default port from the authority, strip a trailing
/// `.git` and trailing slashes from the path. The scheme must be
/// https (or http for a test instance); anything else is not a
/// repo URL this client can name.
pub(crate) fn normalize_repo_url(url: &str) -> Result<String, GeectlError> {
    let invalid = |reason: &str| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid repo URL {}: {reason}", sanitize_url_for_error(url)),
        )
    };
    let (scheme_raw, rest) = url.split_once("://").ok_or_else(|| invalid("no scheme"))?;
    // The scheme compares case-insensitively: `HTTPS://` and
    // `Git+https://` name the same repo as their lowercase forms,
    // and the default-port strip below sees the lowered scheme.
    let scheme = scheme_raw.to_ascii_lowercase();
    let scheme = scheme.strip_prefix("git+").unwrap_or(&scheme);
    if scheme != "https" && scheme != "http" {
        return Err(invalid(
            "the scheme must be https (or http for a test instance)",
        ));
    }
    // An empty authority names no host — and the `url` crate reads
    // `https:///pool/systemd` as a host named `pool`, so the check
    // happens here, on the raw input, before parsing.
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(invalid("no host"));
    }
    // The raw authority must carry no character the `url` crate
    // normalizes away (see `raw_authority_has_ignored_characters`):
    // the reparse below would otherwise read
    // `https://git\thub.com/owner/repo` as host github.com while the
    // raw spelling names no such host.
    if raw_authority_has_ignored_characters(authority) {
        return Err(invalid(
            "the authority must not contain a tab, newline, carriage return, backslash, or leading/trailing control character or space",
        ));
    }
    // Parse under the normalized scheme, not the raw one: the
    // `url` crate knows no default port for `git+https`, so parsing
    // the raw spelling keeps an explicit `:443`; under `https` it
    // folds, and the normalised prefix drops it as intended.
    let reparsed = format!("{scheme}://{rest}");
    let parsed = url::Url::parse(&reparsed).map_err(|_| invalid("no host/path"))?;
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) => domain.to_string(),
        Some(url::Host::Ipv4(addr)) => addr.to_string(),
        Some(url::Host::Ipv6(addr)) => format!("[{addr}]"),
        None => return Err(invalid("no host")),
    };
    let host = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    // A `?trackingbranch=...` query names the tracked branch, not
    // the repository, and a `#fragment` names a branch (or a pin):
    // the `url` crate splits both off the path already, so neither
    // changes which repo the URL names.
    let path = parsed.path();
    let path = path.strip_suffix(".git").unwrap_or(path);
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        return Err(invalid("no host/path"));
    }
    Ok(format!("{scheme}://{host}{path}"))
}

/// Decode `%XX` sequences in a branch value (the fragment or the
/// `trackingbranch` value may carry an encoded branch name). A
/// malformed sequence is left as-is rather than failing the whole
/// parse — the branch is validated again by the server.
pub(crate) fn percent_decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_in_segment_produces_one_encoded_element() {
        // A segment containing `/` must become one element (%2F), never
        // two path elements — this is the injection the builder prevents.
        let url = UrlBuilder::new("https://api.opensuse.org")
            .unwrap()
            .segment("public")
            .segment("source")
            .segment("openSUSE:Factory")
            .segment("foo/bar")
            .build();
        assert_eq!(
            url,
            "https://api.opensuse.org/public/source/openSUSE:Factory/foo%2Fbar"
        );
    }

    #[test]
    fn colon_is_preserved_in_path_segments() {
        // The OBS project:package separator is legal in a segment.
        assert_eq!(
            encode_path_segment("devel:languages:python"),
            "devel:languages:python"
        );
    }

    #[test]
    fn space_is_percent_twenty_in_both_encoders() {
        // The most common encoding, pinned in both contexts.
        assert_eq!(encode_path_segment("a b"), "a%20b");
        assert_eq!(encode_query_value("a b"), "a%20b");
    }

    #[test]
    fn plus_is_encoded_in_query_values() {
        // `+` in a query value decodes as a space, so it must be encoded.
        // `:` is the other half of the path-vs-query distinction: kept in
        // a path segment, encoded in a query value.
        assert_eq!(encode_query_value("gcc-c++"), "gcc-c%2B%2B");
        assert_eq!(encode_query_value("a:b"), "a%3Ab");
        let url = UrlBuilder::new("https://example.com")
            .unwrap()
            .segment("search")
            .query("name", "gcc-c++")
            .build();
        assert_eq!(url, "https://example.com/search?name=gcc-c%2B%2B");
    }

    #[test]
    fn segments_are_not_stripped() {
        // No strip/lstrip on segments: a leading or trailing `/` in a
        // segment is encoded, not silently removed.
        assert_eq!(encode_path_segment("/foo/"), "%2Ffoo%2F");
    }

    #[test]
    fn empty_segments_are_kept() {
        // The same URL `build_url` builds: an empty segment is an empty path element.
        let url = UrlBuilder::new("https://example.com")
            .unwrap()
            .segment("a")
            .segment("")
            .segment("b")
            .build();
        assert_eq!(url, "https://example.com/a//b");
        let url = UrlBuilder::new("https://example.com/")
            .unwrap()
            .segment("a")
            .build();
        assert_eq!(url, "https://example.com/a");
    }

    #[test]
    fn http_base_is_rejected() {
        // An http base would send credentials in cleartext.
        assert!(UrlBuilder::new("http://api.opensuse.org").is_err());
        assert!(UrlBuilder::new("api.opensuse.org").is_err());
        assert!(UrlBuilder::new("https://api.opensuse.org").is_ok());
        // A tab, newline, or carriage return in the
        // scheme is stripped by the `url` crate, so `ht\ttps://...`
        // would otherwise read as an https base; the raw scheme
        // must be https. Mixed case still passes.
        assert!(UrlBuilder::new("ht\ttps://api.opensuse.org").is_err());
        assert!(UrlBuilder::new("ht\ntps://api.opensuse.org").is_err());
        assert!(UrlBuilder::new("HTTPS://api.opensuse.org").is_ok());
    }

    #[test]
    fn base_authority_rejects_whatwg_ignored_characters() {
        // The base is used verbatim when
        // building, so a tab, newline, or carriage return in the
        // authority — or a backslash, or a leading/trailing control
        // character or space — must be rejected, not stripped to a
        // host the raw spelling does not name.
        for bad in [
            "https://api.open\tsuse.org",
            "https://api.open\nsuse.org",
            "https://api.open\rsuse.org",
            "https://api.opensuse.org\\evil.com",
            "https://api.opensuse.org ",
            "https://\u{1}api.opensuse.org",
        ] {
            assert!(UrlBuilder::new(bad).is_err(), "{bad:?}");
        }
        assert!(UrlBuilder::new("https://api.opensuse.org").is_ok());
    }

    #[test]
    fn https_base_without_host_is_rejected() {
        // `https://` and `https:///path` pass the scheme check but name
        // no server; they must fail fast here, not at the first request.
        assert!(UrlBuilder::new("https://").is_err());
        assert!(UrlBuilder::new("https:///path").is_err());
        assert!(UrlBuilder::new("https://?q=1").is_err());
        assert!(UrlBuilder::new("https://api.opensuse.org").is_ok());
    }

    #[test]
    fn repeated_query_keys_are_kept_in_order() {
        // Repeated keys are kept, in order — the array form
        // (`k2[]=v2&k2[]=v3`): the builder never deduplicates.
        let url = UrlBuilder::new("https://example.com")
            .unwrap()
            .segment("search")
            .query("k2[]", "v2")
            .query("k2[]", "v3")
            .build();
        assert_eq!(url, "https://example.com/search?k2%5B%5D=v2&k2%5B%5D=v3");
    }

    #[test]
    fn query_values_are_strings_the_caller_formats() {
        // Ints and bools have no builder conversion: the caller
        // formats them (`?int=1`, `true` → `1`, `false` → `0`) and
        // passes the string. The builder only encodes.
        let url = UrlBuilder::new("https://example.com")
            .unwrap()
            .segment("search")
            .query("int", "1")
            .query("flag", "0")
            .build();
        assert_eq!(url, "https://example.com/search?int=1&flag=0");
    }

    #[test]
    fn userinfo_is_stripped_from_error_urls() {
        // A URL with embedded credentials must never reach an error message.
        assert_eq!(
            sanitize_url_for_error("https://user:secret@example.com/path"),
            "https://example.com/path"
        );
        assert_eq!(
            sanitize_url_for_error("https://example.com/path"),
            "https://example.com/path"
        );
        assert_eq!(
            sanitize_url_for_error("https://user@example.com/"),
            "https://example.com/"
        );
        // An scp-like URL has no scheme, so its user strips the
        // same way: the two SSH forms must not render differently
        // in error context.
        assert_eq!(
            sanitize_url_for_error("git@src.opensuse.org:pool/systemd.git"),
            "src.opensuse.org:pool/systemd.git"
        );
        assert_eq!(
            sanitize_url_for_error("example.com:pool/repo.git"),
            "example.com:pool/repo.git"
        );
    }

    #[test]
    fn userinfo_is_stripped_from_single_slash_scheme_urls() {
        // WHATWG reads a single `/` after a special scheme as the
        // authority slashes, so `https:/user:secret@host/...` carries
        // userinfo even without `://` - and the `://` branch never
        // sees it. The error form strips the whole userinfo; the
        // display form keeps the username and strips the password.
        assert_eq!(
            sanitize_url_for_error("https:/user:secret@api.opensuse.org/build/openSUSE:Factory/standard/x86_64/vim/_log"),
            "https:/api.opensuse.org/build/openSUSE:Factory/standard/x86_64/vim/_log"
        );
        assert_eq!(
            sanitize_url_for_error("https:/user:p@ss@example.com/path"),
            "https:/example.com/path"
        );
        // A mixed-case scheme normalizes the same way the plain
        // spelling does (the single-slash form is read as an
        // scp-like remote downstream): the credentialed form
        // sanitizes to exactly the plain form.
        assert_eq!(
            sanitize_url_for_error("HTTPS:/user:secret@example.com/path"),
            sanitize_url_for_error("HTTPS:/example.com/path")
        );
        assert_eq!(
            sanitize_url_for_display("https:/user:secret@example.com/path"),
            "https:/user@example.com/path"
        );
        assert_eq!(
            sanitize_url_for_display("https:/:secret@example.com/path"),
            "https:/example.com/path"
        );
        // An `@` past the first `/` is path data, not userinfo.
        assert_eq!(
            sanitize_url_for_error("https:/example.com/path@x"),
            "https:/example.com/path@x"
        );
        // A single-letter scheme is a Windows drive path, not a
        // URL authority: the `user@host` directory keeps its name,
        // and the whole spelling passes through unchanged on every
        // platform. The drive letter is NOT lowercased the way the
        // mixed-case scheme above normalizes: gix-url reads `C:/...`
        // as an scp-like remote with host `c` on Linux but as a
        // drive path on Windows, so lowercasing it here would make
        // the error spelling platform-dependent.
        assert_eq!(
            sanitize_url_for_error("C:/user@host/path"),
            "C:/user@host/path"
        );
        // A non-special scheme reads the segment as a path, so only
        // a `user:pass@` spelling strips - and the build-log error
        // path that pastes one never echoes the password.
        assert_eq!(
            sanitize_url_for_error(
                "ssh:/user:secret@api.opensuse.org/build/openSUSE:Factory/standard/x86_64/vim/_log"
            ),
            "ssh:/api.opensuse.org/build/openSUSE:Factory/standard/x86_64/vim/_log"
        );
        assert_eq!(
            sanitize_url_for_error("git:/user:secret@host:path"),
            "git:/host:path"
        );
        assert_eq!(
            sanitize_url_for_error("unknown-scheme:/user:secret@host/path"),
            "unknown-scheme:/host/path"
        );
        // A bare `user@` in a non-special scheme is path data, not
        // userinfo: it stays, as does a one-letter scheme's whole
        // segment - a local path is echoed as a path, never
        // rewritten into a URL.
        assert_eq!(
            sanitize_url_for_error("ssh:/user@host/path"),
            "ssh:/user@host/path"
        );
        assert_eq!(
            sanitize_url_for_error("C:/user:secret@host/path"),
            "C:/user:secret@host/path"
        );
        // The short-circuit is on the one-letter scheme, not the
        // slash: a drive-relative spelling keeps its case too, so
        // the error spelling never depends on which platform's
        // library read it.
        assert_eq!(sanitize_url_for_error("C:repo"), "C:repo");
        assert_eq!(
            sanitize_url_for_display("ssh:/user:secret@host/path"),
            "ssh:/user@host/path"
        );
        assert_eq!(
            sanitize_url_for_display("C:/user:secret@host/path"),
            "C:/user:secret@host/path"
        );
    }

    #[test]
    fn opaque_url_setter_failure_falls_back_to_raw_strip() {
        // `custom:path://user:MARKER@host` parses as an opaque URL,
        // so `set_username`/`set_password` fail: ignoring those
        // failures leaves the credential in the sanitized form. The
        // raw strip must remove it instead.
        assert_eq!(
            sanitize_url_for_error("custom:path://user:MARKER@host"),
            "custom:path://host"
        );
        assert_eq!(
            sanitize_url_for_error("custom:path://user:MARKER@host?x=1"),
            "custom:path://host?x=1"
        );
        // No userinfo, no strip: an opaque path without `@` passes
        // through unchanged, as does a scheme with no `://`.
        assert_eq!(
            sanitize_url_for_error("custom:path://host"),
            "custom:path://host"
        );
        assert_eq!(
            sanitize_url_for_error("mailto:user@example.com"),
            "mailto:user@example.com"
        );
        // Display keeps the username and strips only the password.
        assert_eq!(
            sanitize_url_for_display("custom:path://user:SECRET@host"),
            "custom:path://user@host"
        );
        assert_eq!(
            sanitize_url_for_display("custom:path://user@host"),
            "custom:path://user@host"
        );
        assert_eq!(
            sanitize_url_for_display("mailto:user@example.com"),
            "mailto:user@example.com"
        );
    }

    #[test]
    fn zero_slash_and_backslash_special_scheme_spellings_strip_userinfo() {
        // WHATWG reads a special scheme with no slashes
        // (`https:user@host`) and with backslashes
        // (`https:\user@host`) as an authority URL, so both carry
        // userinfo the `://` branch never sees. The error form
        // strips the whole userinfo; the display form keeps the
        // username and strips the password.
        assert_eq!(
            sanitize_url_for_error("https:user:MARKER@host/path"),
            "https:host/path"
        );
        assert_eq!(
            sanitize_url_for_error("https:user@host/path"),
            "https:host/path"
        );
        assert_eq!(
            sanitize_url_for_error("https:\\user:MARKER@host/path"),
            "https:\\host/path"
        );
        assert_eq!(
            sanitize_url_for_error("https:\\\\user:MARKER@host/path"),
            "https:\\\\host/path"
        );
        assert_eq!(
            sanitize_url_for_error("https:/\\user:MARKER@host/path"),
            "https:/\\host/path"
        );
        assert_eq!(
            sanitize_url_for_error("https:user:MARKER@host?next=/a"),
            "https:host?next=/a"
        );
        // A non-special scheme with no slashes is an opaque path,
        // not an authority URL, so its `user:pass@` shape stays.
        assert_eq!(
            sanitize_url_for_error("ssh:user:MARKER@host/path"),
            "ssh:user:MARKER@host/path"
        );
        assert_eq!(
            sanitize_url_for_display("https:user:SECRET@host/path"),
            "https:user@host/path"
        );
        assert_eq!(
            sanitize_url_for_display("https:\\user:SECRET@host/path"),
            "https:\\user@host/path"
        );
        assert_eq!(
            sanitize_url_for_display("https:user@host/path"),
            "https:user@host/path"
        );
        assert_eq!(
            sanitize_url_for_display("https::SECRET@host/path"),
            "https:host/path"
        );
        assert_eq!(
            sanitize_url_for_display("ssh:user:SECRET@host/path"),
            "ssh:user:SECRET@host/path"
        );
    }

    #[test]
    fn serialized_empty_path_slash_is_never_a_query_slash() {
        // A non-special scheme serializes `ssh://host?next=/a`
        // with no empty-path slash, so the first `/` after the
        // authority belongs to the query and must stay. The same
        // holds for a fragment, and for the display helper, which
        // shares the helper.
        assert_eq!(
            sanitize_url_for_error("ssh://host?next=/a"),
            "ssh://host?next=/a"
        );
        assert_eq!(
            sanitize_url_for_display("ssh://host?next=/a"),
            "ssh://host?next=/a"
        );
        assert_eq!(
            sanitize_url_for_error("ssh://host#frag/x"),
            "ssh://host#frag/x"
        );
        // A special scheme does serialize the empty-path slash, so
        // it still drops — with and without userinfo.
        assert_eq!(
            sanitize_url_for_error("https://host?next=/a"),
            "https://host?next=/a"
        );
        assert_eq!(
            sanitize_url_for_error("ssh://user:MARKER@host?next=/a"),
            "ssh://host?next=/a"
        );
        assert_eq!(sanitize_url_for_error("ssh://host"), "ssh://host");
        assert_eq!(sanitize_url_for_error("https://host"), "https://host");
    }

    #[test]
    fn triple_slash_fallback_inspects_the_real_authority() {
        // `https:///user:MARKER@host:bad/path`: the bad port makes
        // parsing fail, and the extra slash makes the raw fallback
        // inspect an empty authority — the credential must still
        // strip, in both sanitizers and in free text.
        assert_eq!(
            sanitize_url_for_error("https:///user:MARKER@host:bad/path"),
            "https:///host:bad/path"
        );
        assert_eq!(
            sanitize_url_for_display("https:///user:MARKER@host:bad/path"),
            "https:///user@host:bad/path"
        );
        // Four slashes: WHATWG ignores all of them before the
        // authority, so the fallback must too.
        assert_eq!(
            sanitize_url_for_error("https:////user:MARKER@host:bad/path"),
            "https:////host:bad/path"
        );
        // A backslash after `://` is a slash to WHATWG for a
        // special scheme, so it counts as the ignored separator too.
        assert_eq!(
            sanitize_url_for_error("https://\\user:MARKER@host:bad/path"),
            "https://\\host:bad/path"
        );
        // Free text inherits the fix through the error sanitizer.
        assert_eq!(
            redact_credentials_in_text("clone https:///user:MARKER@host:bad/path failed"),
            "clone https:///host:bad/path failed"
        );
        // A non-special scheme with an empty authority has no
        // authority at all: the `@` is path data and stays.
        assert_eq!(
            sanitize_url_for_error("custom:///user:MARKER@host:bad/path"),
            "custom:///user:MARKER@host:bad/path"
        );
        // `file:` is a special scheme, so WHATWG reads the text
        // after `///` as an authority after all: its userinfo
        // strips like any other special scheme's.
        assert_eq!(
            sanitize_url_for_error("file:///user:MARKER@host/path"),
            "file:///host/path"
        );
        // A password containing `@` strips at the last one, as in
        // the two-slash fallback.
        assert_eq!(
            sanitize_url_for_error("https:///user:p@ss@host:bad/path"),
            "https:///host:bad/path"
        );
        // The two-slash spelling with a bad port still strips.
        assert_eq!(
            sanitize_url_for_error("https://user:MARKER@host:bad/path"),
            "https://host:bad/path"
        );
        // An empty username drops the whole userinfo, in both
        // sanitizers.
        assert_eq!(
            sanitize_url_for_error("https:///:MARKER@host:bad/path"),
            "https:///host:bad/path"
        );
        assert_eq!(
            sanitize_url_for_display("https:///:MARKER@host:bad/path"),
            "https:///host:bad/path"
        );
        // A credential-named query value redacts on top of the strip.
        assert_eq!(
            sanitize_url_for_error("https:///user:MARKER@host:bad/path?token=SECRET"),
            "https:///host:bad/path?token=[redacted]"
        );
        // The scheme compares the way WHATWG reads it: uppercase,
        // and with a tab the parser strips.
        assert_eq!(
            sanitize_url_for_error("HTTPS:///user:MARKER@host:bad/path"),
            "HTTPS:///host:bad/path"
        );
        assert_eq!(
            sanitize_url_for_error("ht\ttps:///user:MARKER@host:bad/path"),
            "ht\ttps:///host:bad/path"
        );
        // Mixed separators ignore the same way.
        assert_eq!(
            sanitize_url_for_error("https:////\\user:MARKER@host:bad/path"),
            "https:////\\host:bad/path"
        );
        // A non-special scheme with one slash still strips a
        // `user:pass@` spelling — the slash count is not the rule,
        // the colon before `@` is.
        assert_eq!(
            sanitize_url_for_error("ssh:/user:MARKER@host/path"),
            "ssh:/host/path"
        );
    }
    #[test]
    fn display_keeps_user_strips_password() {
        // Display keeps the username — an SSH user name is not a
        // credential — and strips only the password.
        assert_eq!(
            sanitize_url_for_display("ssh://git@example.org/alice/vim.git"),
            "ssh://git@example.org/alice/vim.git"
        );
        assert_eq!(
            sanitize_url_for_display("ssh://git@host:2222/owner/repo.git"),
            "ssh://git@host:2222/owner/repo.git"
        );
        assert_eq!(
            sanitize_url_for_display("https://token:secret@example.org/alice/vim.git"),
            "https://token@example.org/alice/vim.git"
        );
        // A password containing `@` is fully stripped (the last `@`
        // ends the userinfo, as in the error helper).
        assert_eq!(
            sanitize_url_for_display("https://user:p@ss@example.com/path"),
            "https://user@example.com/path"
        );
        // No scheme, no userinfo: the scp form and plain URLs pass
        // through unchanged.
        assert_eq!(
            sanitize_url_for_display("gitea@example.com:pool/repo.git"),
            "gitea@example.com:pool/repo.git"
        );
        assert_eq!(
            sanitize_url_for_display("https://example.com/path"),
            "https://example.com/path"
        );
        // An `@` outside the authority is data, not userinfo.
        assert_eq!(
            sanitize_url_for_display("https://example.com/path@x"),
            "https://example.com/path@x"
        );
        assert_eq!(
            sanitize_url_for_display("https://example.com/search?q=a@b"),
            "https://example.com/search?q=a@b"
        );
        assert_eq!(
            sanitize_url_for_display("https://example.com/path#frag@x"),
            "https://example.com/path#frag@x"
        );
        // An empty username keeps nothing: the whole userinfo goes,
        // so no dangling `@` is left.
        assert_eq!(
            sanitize_url_for_display("https://:secret@example.com/path"),
            "https://example.com/path"
        );
        assert_eq!(
            sanitize_url_for_display("https://@example.com/path"),
            "https://example.com/path"
        );
        // Credential-named query values are redacted for display too.
        assert_eq!(
            sanitize_url_for_display("https://user:secret@example.com/path?token=tok-fake-123"),
            "https://user@example.com/path?token=[redacted]"
        );
    }

    #[test]
    fn at_sign_in_password_is_stripped_with_last_at() {
        // RFC 3986: userinfo ends at the LAST `@` in the authority — a
        // password may itself contain `@`. Stripping at the first `@`
        // would leave part of the password in the sanitized URL.
        assert_eq!(
            sanitize_url_for_error("https://user:p@ss@example.com/path"),
            "https://example.com/path"
        );
    }

    #[test]
    fn at_sign_outside_the_authority_is_left_alone() {
        // An `@` in the path, query, or fragment is data, not a
        // credential separator. Stripping at it would misname the
        // resource (and hide the real path from the error).
        assert_eq!(
            sanitize_url_for_error("https://example.com/path@x"),
            "https://example.com/path@x"
        );
        assert_eq!(
            sanitize_url_for_error("https://example.com/search?q=a@b"),
            "https://example.com/search?q=a@b"
        );
        assert_eq!(
            sanitize_url_for_error("https://example.com/path#frag@x"),
            "https://example.com/path#frag@x"
        );
        // Only the authority userinfo is stripped; the query `@` stays.
        assert_eq!(
            sanitize_url_for_error("https://user:secret@example.com/path?x=@y"),
            "https://example.com/path?x=@y"
        );
    }

    #[test]
    fn credentials_in_free_text_are_redacted_per_url() {
        // Git stderr names the remote URL in a failure line; the
        // credential in it must not reach the error message, while
        // the host and path still name the resource.
        assert_eq!(
            redact_credentials_in_text(
                "fatal: unable to access 'https://user:pass@example.com/pool/repo.git/': The requested URL returned error: 403"
            ),
            "fatal: unable to access 'https://example.com/pool/repo.git/': The requested URL returned error: 403"
        );
        // Last `@` wins, like the whole-URL sanitizer.
        assert_eq!(
            redact_credentials_in_text("https://user:p@ss@example.com/x"),
            "https://example.com/x"
        );
        // Two URLs in one line are both redacted.
        assert_eq!(
            redact_credentials_in_text(
                "from https://a:b@one.example/r to https://c:d@two.example/r"
            ),
            "from https://one.example/r to https://two.example/r"
        );
        // A URL with no path still redacts, and an ssh URL loses
        // its user the same way the whole-URL sanitizer strips it.
        assert_eq!(
            redact_credentials_in_text("https://user:pass@example.com"),
            "https://example.com"
        );
        assert_eq!(
            redact_credentials_in_text("ssh://git@example.com/pool/repo.git"),
            "ssh://example.com/pool/repo.git"
        );
        // A credential carried as a query value is redacted too.
        assert_eq!(
            redact_credentials_in_text("fetch https://example.com/r?token=SECRET failed"),
            "fetch https://example.com/r?token=[redacted] failed"
        );
        // A multi-byte char directly before the scheme must not
        // panic: the scheme start advances by the char's length.
        assert_eq!(
            redact_credentials_in_text("…https://user:pass@example.com/x"),
            "…https://example.com/x"
        );
    }

    #[test]
    fn at_sign_outside_a_url_is_left_alone_in_free_text() {
        // No `://` means no URL shape: a bare address or an `@` in
        // prose is data, not a credential separator.
        assert_eq!(
            redact_credentials_in_text("author user@example.com pushed"),
            "author user@example.com pushed"
        );
        assert_eq!(
            redact_credentials_in_text("https://example.com/path@x"),
            "https://example.com/path@x"
        );
        assert_eq!(
            redact_credentials_in_text("https://example.com/search?q=a@b"),
            "https://example.com/search?q=a@b"
        );
    }

    #[test]
    fn credential_query_values_are_redacted() {
        // A secret carried as a query value (the create-token
        // `scm_token`) must read `[redacted]` in the sanitized URL
        // the debug channel and error messages print — never the
        // value. Non-credential parameters pass through unchanged,
        // and redaction is by parameter name, never by value.
        assert_eq!(
            sanitize_url_for_error("https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=workflow&scm_token=ghp_scm_pat"),
            "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=workflow&scm_token=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error(
                "https://user:secret@example.com/path?scm_token=ghp_scm_pat&x=1"
            ),
            "https://example.com/path?scm_token=[redacted]&x=1"
        );
        assert_eq!(
            sanitize_url_for_error("https://example.com/search?q=token"),
            "https://example.com/search?q=token"
        );
    }

    #[test]
    fn url_path_strips_scheme_authority_and_userinfo() {
        assert_eq!(
            url_path("https://api.opensuse.org/source/foo/bar?rev=1"),
            "/source/foo/bar?rev=1"
        );
        assert_eq!(
            url_path("https://user:secret@example.com/source/foo"),
            "/source/foo"
        );
        assert_eq!(url_path("https://api.opensuse.org"), "/");
    }

    #[test]
    fn normalize_repo_url_matches_the_parse() {
        // Every spelling the parse accepts normalises to the same
        // repo URL the prefix search sends.
        for spelling in [
            "https://src.opensuse.org/pool/systemd",
            "https://src.opensuse.org/pool/systemd.git",
            "git+https://src.opensuse.org/pool/systemd",
            "https://src.opensuse.org:443/pool/systemd",
            "https://fbui@src.opensuse.org/pool/systemd",
            "https://src.opensuse.org/pool/systemd/",
            "HTTPS://src.opensuse.org/pool/systemd",
            "Git+https://src.opensuse.org/pool/systemd",
            "HTTPS://src.opensuse.org:443/pool/systemd",
        ] {
            assert_eq!(
                normalize_repo_url(spelling).unwrap(),
                "https://src.opensuse.org/pool/systemd",
                "{spelling}"
            );
        }
        assert_eq!(
            normalize_repo_url("https://src.opensuse.org:8443/pool/systemd").unwrap(),
            "https://src.opensuse.org:8443/pool/systemd"
        );
        for invalid in [
            "pool/systemd",
            "ssh://git@src.opensuse.org/pool/systemd",
            "https:///pool/systemd",
        ] {
            assert!(normalize_repo_url(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn normalize_repo_url_rejects_whatwg_ignored_characters_in_authority() {
        // The reparse below would otherwise
        // read `https://git\thub.com/owner/repo` as host github.com
        // while the raw spelling names no such host.
        for bad in [
            "https://git\thub.com/owner/repo",
            "https://git\nhub.com/owner/repo",
            "https://git\rhub.com/owner/repo",
            "https://github.com\\evil.com/owner/repo",
            "https://github.com /owner/repo",
        ] {
            assert!(normalize_repo_url(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            normalize_repo_url("https://github.com/owner/repo").unwrap(),
            "https://github.com/owner/repo"
        );
    }

    #[test]
    fn normalize_repo_url_error_names_the_url_sanitized() {
        // A credential-bearing URL that fails to normalize must not
        // leak its userinfo through the error.
        let err = normalize_repo_url("https://user:pass@example.com").unwrap_err();
        let text = err.to_string();
        assert!(
            !text.contains("user:pass") && !text.contains("pass@"),
            "a normalize error must never echo a credential; error: {text}"
        );
        assert!(
            text.contains("https://example.com"),
            "the normalize error names the sanitized URL; error: {text}"
        );
    }

    #[test]
    fn bare_authority_rejects_whitespace_and_empty_host() {
        assert!(is_bare_authority("api.opensuse.org"));
        assert!(is_bare_authority("127.0.0.1:3000"));
        assert!(is_bare_authority("[::1]:3000"));
        assert!(is_bare_authority("[::1]"));
        assert!(is_bare_authority("[::1]:8080"));
        // Whitespace anywhere in the authority is not a host.
        assert!(!is_bare_authority("api.opensuse.org "));
        assert!(!is_bare_authority("api .opensuse.org"));
        assert!(!is_bare_authority("api\t.opensuse.org"));
        // An empty host: a bare port, or empty brackets.
        assert!(!is_bare_authority(":3000"));
        assert!(!is_bare_authority("[]"));
        assert!(!is_bare_authority("[]:3000"));
        // An unterminated or spoofed bracketed host is not a host.
        assert!(!is_bare_authority("["));
        assert!(!is_bare_authority("[::1"));
        assert!(!is_bare_authority("[::1]evil.com"));
        assert!(!is_bare_authority(""));
        // A port, when present, is a decimal port number.
        assert!(is_bare_authority("api.opensuse.org:443"));
        assert!(is_bare_authority("api.opensuse.org:65535"));
        // An empty port means the default port: accepted, as before.
        assert!(is_bare_authority("api.opensuse.org:"));
        assert!(!is_bare_authority("api.opensuse.org:abc"));
        assert!(!is_bare_authority("api.opensuse.org:80x"));
        assert!(!is_bare_authority("api.opensuse.org:99999"));
        assert!(!is_bare_authority("[::1]:abc"));
    }

    #[test]
    fn percent_decode_decodes_leaves_malformed_and_replaces_invalid_utf8() {
        assert_eq!(percent_decode("feature%2Fx"), "feature/x");
        assert_eq!(percent_decode("%2f"), "/");
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("plain"), "plain");
        // A malformed sequence stays as-is: a bare `%`, a
        // truncated pair, and non-hex digits.
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("a%2"), "a%2");
        assert_eq!(percent_decode("%ZZ"), "%ZZ");
        // Decoded bytes that are not UTF-8 read lossy.
        assert_eq!(percent_decode("%FF"), "\u{FFFD}");
        assert_eq!(percent_decode("%C3%A9"), "é");
    }
}
