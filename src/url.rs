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

/// Percent-encode a path segment. Alphanumerics and `-_.~:` pass through;
/// everything else (including `/`) is percent-encoded per byte.
pub fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Percent-encode a query value. Alphanumerics and `-_.~` pass through;
/// everything else (including `+`, which a query string decodes as a
/// space) is percent-encoded per byte.
pub fn encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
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
        if !base.starts_with("https://") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "URL base must use https://",
            ));
        }
        // The base must carry a host: `https://` and `https:///path`
        // pass the scheme check but name no server.
        let after_scheme = &base["https://".len()..];
        let host_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        if after_scheme[..host_end].is_empty() {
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

/// Strip any userinfo (`user:pass@`) from a URL before it is used in an
/// error context, and redact the values of credential-named query
/// parameters (`scm_token`, `token`, ...). A URL with embedded
/// credentials must never leak into an error message, a log, or
/// stdout — the context names the resource, not the credential.
///
/// Public so the live-test harness strips userinfo the same way before
/// printing a URL.
pub fn sanitize_url_for_error(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after_scheme = scheme_end + 3;
    let rest = &url[after_scheme..];
    // The authority ends at the first `/`, `?`, or `#`. Userinfo only
    // exists inside the authority; an `@` in the path, query, or
    // fragment is data, not a credential separator, and must be left
    // alone (stripping at it would misname the resource).
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    // Userinfo ends at the LAST `@` in the authority (RFC 3986): a
    // password may itself contain `@` (e.g. user:p@ss@host), so
    // stripping at the first `@` would leave part of the password in
    // the sanitized URL.
    let stripped = match rest[..authority_end].rfind('@') {
        Some(at) => {
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..after_scheme]);
            out.push_str(&rest[at + 1..]);
            out
        }
        None => url.to_string(),
    };
    redact_credential_query_values(&stripped)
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
    let after_scheme = match safe.find("://") {
        Some(pos) => &safe[pos + 3..],
        None => return safe,
    };
    match after_scheme.find('/') {
        Some(pos) => after_scheme[pos..].to_string(),
        None => "/".to_string(),
    }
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
    fn plus_is_encoded_in_query_values() {
        // `+` in a query value decodes as a space, so it must be encoded.
        assert_eq!(encode_query_value("gcc-c++"), "gcc-c%2B%2B");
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
    fn query_encoding_table() {
        // Query values: space encodes as `%20` (never `+` — the
        // builder's intentional difference from the reference, whose
        // `+` would decode as a space only in a form body, not in a
        // raw query string the server reads as XPath), `/` as `%2F`,
        // `:` as `%3A`.
        assert_eq!(encode_query_value("a b"), "a%20b");
        assert_eq!(encode_query_value("a/b"), "a%2Fb");
        assert_eq!(encode_query_value("a:b"), "a%3Ab");
    }

    #[test]
    fn path_encoding_table() {
        // Path segments: `/` is always encoded (never a second
        // element), a space is `%20`, `:` is preserved (the OBS
        // `project:package` separator).
        assert_eq!(encode_path_segment("a b"), "a%20b");
        assert_eq!(encode_path_segment("a/b"), "a%2Fb");
        assert_eq!(encode_path_segment("a:b"), "a:b");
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
}
