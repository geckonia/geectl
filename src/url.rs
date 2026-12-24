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
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

pub use opensuse_source_validator::support::encode_path_segment;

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

#[cfg(test)]
pub(crate) use opensuse_source_validator::support::value_may_carry_credentials;
#[doc(hidden)]
pub(crate) use opensuse_source_validator::support::{
    after_leading_scheme, authority_has_userinfo, decode_name_spelling, is_credential_name,
    is_name_format_char, normalize_name, percent_decode, raw_authority_has_ignored_characters,
    text_has_credential_assignment, url_has_credential_pair, url_has_nested_credential_url,
    url_text_has_userinfo,
};
pub use opensuse_source_validator::support::{
    redact_credentials_in_text, sanitize_authority_for_error, sanitize_url_for_display,
    sanitize_url_for_error, url_has_credentials, url_path,
};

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
/// A `:port`, when present, must be a decimal port number the
/// `url` crate accepts (an empty port means the default port):
/// the parse below rejects a non-decimal or out-of-range port,
/// so no separate check is needed. An `@` inside it is userinfo,
/// and so is a
/// percent-encoded one: the authority is decoded before the check,
/// so `user:pass%40host` is refused the same way `user:pass@host`
/// is.
pub(crate) fn is_bare_authority(authority: &str) -> bool {
    // The `url` crate trims leading/trailing whitespace from its
    // input and accepts userinfo, so those are checked on the raw
    // authority first: a base must never carry them. The rest —
    // the host, the bracketed-IPv6 shape, the port — is the
    // library's parse.
    !authority.is_empty()
        && !authority.contains(['/', '?', '#', '@'])
        && !authority_has_userinfo(authority)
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

/// The base with its scheme lowercased: URL schemes are
/// case-insensitive, so `HTTPS://host` names the same instance
/// as `https://host` and normalizes to the lowercase spelling
/// every comparison and URL build expects. A string with no
/// `://` scheme delimiter passes through unchanged, for the
/// caller's validation to refuse.
pub(crate) fn lowercase_scheme(base: &str) -> String {
    match base.split_once("://") {
        Some((scheme, rest)) => format!("{}://{rest}", scheme.to_ascii_lowercase()),
        None => base.to_string(),
    }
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
    let base = lowercase_scheme(base.trim_end_matches('/'));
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
    Ok(base)
}

/// Strip what does not change which instance an authority names:
/// userinfo (`user@host`) and the scheme's default port
/// (`:443` for https, `:80` for http, `:22` for ssh, `:9418`
/// for git). A non-default port is kept — it names a different
/// instance. Only a literal `@` separates userinfo: an encoded
/// one (`github.com%40src.opensuse.org`) is host text naming
/// no such host, never userinfo in front of the spoofed one —
/// unlike the error sanitizer, which over-strips encoded
/// spellings so a credential cannot hide in one. The authority
/// ends at the first `?` or `#`: what follows is query or
/// fragment text, so `github.com#@src.opensuse.org` names
/// github.com, not the instance after the fragment mark.
pub(crate) fn normalize_authority(authority: &str, scheme: &str) -> String {
    let authority = authority.split(['?', '#']).next().unwrap_or(authority);
    let hostport = match authority.rsplit_once('@') {
        Some((_userinfo, hostport)) => hostport,
        None => authority,
    };
    let default_port = match scheme {
        "https" => ":443",
        "http" => ":80",
        "ssh" => ":22",
        "git" => ":9418",
        _ => "",
    };
    hostport
        .strip_suffix(default_port)
        .unwrap_or(hostport)
        .to_string()
}

/// Normalize a repo URL the way the scmsync URL parser does, so the
/// scmsync search and the parse cannot disagree on what names a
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_has_credentials_spots_userinfo_and_credential_queries() {
        // The detector is the sanitizer's own definition: a URL it
        // leaves byte-identical carries no credential.
        assert!(!url_has_credentials("https://example.com/foo"));
        assert!(!url_has_credentials("https://example.com/foo?next=bar"));
        assert!(url_has_credentials("https://user:s3cret@example.com/foo"));
        // A bare username is userinfo too: a meta or scmsync URL
        // never needs it.
        assert!(url_has_credentials("https://user@example.com/foo"));
        // An encoded colon hides the password from a literal-`:`
        // check, not from the authority strip, which keys on `@`.
        assert!(url_has_credentials("https://user%3As3cret@example.com/foo"));
        // A credential-named query value counts, even when the name
        // is the only credential-shaped part.
        assert!(url_has_credentials("https://example.com/foo?token=s3cret"));
        assert!(!url_has_credentials(
            "https://example.com/foo?next=bar&lang=en"
        ));
        // An scp-like URL carries its user the same way.
        assert!(url_has_credentials("git@example.com:owner/repo.git"));
        // A doubly encoded credentialed URL as a query value.
        assert!(url_has_credentials(
            "https://example.com/foo?next=https%253A%252F%252Fuser%253As3cret%2540evil.example%252Fx"
        ));
        // A nested credentialed URL in the path.
        assert!(url_has_credentials(
            "https://example.com/next/https://user:s3cret@evil.example/x"
        ));
        // A fragment `token=s3cret` is a credential like a query
        // value: the fragment is displayed wherever the URL is,
        // even though it is never sent to the server.
        assert!(url_has_credentials("https://example.com/foo#token=s3cret"));
        // A plain fragment without a credential-named value is not.
        assert!(!url_has_credentials("https://example.com/foo#section-1"));
        assert!(!url_has_credentials("https://example.com/foo#branch=main"));
    }

    #[test]
    fn entity_spelled_pair_separators_redact_like_the_literal() {
        // An ampersand spelled as an entity reference separates
        // pairs the same way `&amp;` does: the following pair is
        // judged under its own name, in the query and in the
        // fragment, by both sanitizers and the credential
        // predicate. The separator spelling itself is preserved.
        for separator in [
            "&amp;", "&#38;", "&#x26;", "&#038;", "&#x026;", "&#59;", "&#x3b;",
        ] {
            for section in ["?", "#"] {
                let url = format!("https://h.example/{section}x=1{separator}token=MARKERvalue123");
                let expected = format!("https://h.example/{section}x=1{separator}token=[redacted]");
                assert_eq!(sanitize_url_for_error(&url), expected, "{url}");
                assert_eq!(sanitize_url_for_display(&url), expected, "{url}");
                assert!(url_has_credentials(&url), "{url}");
            }
        }
        // An entity-spelled assignment separates name and value
        // the same way, spelling preserved.
        for assignment in ["&#61;", "&#x3d;"] {
            for section in ["?", "#"] {
                let url = format!("https://h.example/{section}token{assignment}MARKERvalue123");
                let expected = format!("https://h.example/{section}token{assignment}[redacted]");
                assert_eq!(sanitize_url_for_error(&url), expected, "{url}");
                assert_eq!(sanitize_url_for_display(&url), expected, "{url}");
                assert!(url_has_credentials(&url), "{url}");
            }
        }
        // An entity reference spelling a name is name spelling,
        // not a separator: the pair stays whole, judged by the
        // name it spells, and a benign spelled name passes
        // through byte-identical.
        let url = "https://h.example/?pass&#119;ord=MARKERvalue123";
        assert_eq!(
            sanitize_url_for_error(url),
            "https://h.example/?pass&#119;ord=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_display(url),
            "https://h.example/?pass&#119;ord=[redacted]"
        );
        assert!(url_has_credentials(url));
        for benign in [
            "https://h.example/?na&#109;e=keep&x=1",
            "https://h.example/?name=fish&#38;chips",
            "https://h.example/?name=a&#59;b",
            "https://h.example/#na&#109;e=keep",
            "https://h.example/?name=caf&#233;",
        ] {
            assert_eq!(sanitize_url_for_error(benign), benign, "{benign}");
            assert_eq!(sanitize_url_for_display(benign), benign, "{benign}");
            assert!(!url_has_credentials(benign), "{benign}");
        }
        // An entity reference spelling structure outside pair
        // separators, or an unknown reference, fails closed
        // whole in both sanitizers and the predicate: the
        // HTML-decoded reading and the literal reading
        // disagree on where the credential sits.
        for url in [
            "https://h.example/?x=1&#35;token=MARKERvalue123",
            "https://h.example/p&#63;token=MARKERvalue123",
            "https://user&#58;MARKERvalue123@h.example/",
            "https://user:MARKERvalue123&#64;h.example/",
            "https://h.example/?x=1&foo;token=MARKERvalue123",
        ] {
            assert_eq!(sanitize_url_for_error(url), "[redacted]", "{url}");
            assert_eq!(sanitize_url_for_display(url), "[redacted]", "{url}");
            assert!(url_has_credentials(url), "{url}");
        }
        assert_eq!(
            sanitize_authority_for_error("user:MARKERvalue123&#64;h.example"),
            "[redacted]"
        );
        // Free text redacts the unjudged token whole and
        // keeps the rest of the line.
        assert_eq!(
            redact_credentials_in_text("fetch user&#58;MARKERvalue123@h.example/repo now"),
            "fetch [redacted] now"
        );
        // An encoded pair separator or assignment hides the
        // pair boundary from the literal split: the decoded
        // reading is a credential assignment, so the pair
        // redacts instead of printing under the wrong name.
        for url in [
            "https://h.example/?x=1%26token=MARKERvalue123",
            "https://h.example/?x=1%2526token=MARKERvalue123",
            "https://h.example/#x=1%26token=MARKERvalue123",
        ] {
            let redacted = sanitize_url_for_error(url);
            assert!(!redacted.contains("MARKER"), "{url} -> {redacted}");
            assert!(url_has_credentials(url), "{url}");
        }
        let url = "https://h.example/?token%3DMARKERvalue123";
        assert_eq!(sanitize_url_for_error(url), "https://h.example/?[redacted]");
        assert!(url_has_credentials(url));
        assert!(
            !redact_credentials_in_text("see //evil.example?x=1%26token=MARKERvalue123 here")
                .contains("MARKER")
        );
        // Encoded separators in a benign value stay data.
        for benign in [
            "https://h.example/?name=fish%26chips",
            "https://h.example/?name=a%3Db",
        ] {
            assert_eq!(sanitize_url_for_error(benign), benign, "{benign}");
            assert!(!url_has_credentials(benign), "{benign}");
        }
    }

    #[test]
    fn value_may_carry_credentials_separates_urls_from_file_names() {
        // The Source: gate: a schemed, scheme-relative, or
        // password-form schemeless value is URL-shaped and may
        // carry credentials; a plain file name is not, even with
        // an `@` in it.
        assert!(value_may_carry_credentials(
            "https://user:MARKER@example.com/foo-2.0.tar.gz"
        ));
        assert!(value_may_carry_credentials(
            "//user:MARKER@example.com/foo-2.0.tar.gz"
        ));
        assert!(value_may_carry_credentials(
            "user:MARKER@example.com/foo-2.0.tar.gz"
        ));
        assert!(value_may_carry_credentials(
            "user:MARKER@example.com:foo-2.0.tar.gz"
        ));
        assert!(value_may_carry_credentials(
            "https://example.com/foo.tar.gz?token=MARKER"
        ));
        // A credential-named query or fragment value counts even
        // when the value has no scheme: the sanitizer redacts it,
        // so the gate must open for it (plusky CR on #1255).
        assert!(value_may_carry_credentials(
            "example.org/archive?token=MARKER"
        ));
        assert!(value_may_carry_credentials(
            "example.org/archive#token=SECRET"
        ));
        // A credential smuggled as an encoded nested URL in a
        // query value counts the same way.
        assert!(value_may_carry_credentials(
            "example.org/archive?next=https%3A%2F%2Fuser%3ASECRET%40evil.example%2Fx"
        ));
        assert!(!value_may_carry_credentials("foo@bar-2.0.tar.gz"));
        assert!(!value_may_carry_credentials("foo-2.0.tar.gz"));
        assert!(!value_may_carry_credentials("host:8080/foo.tar.gz"));
        // A bare username without a password is ambiguous with a
        // relative path and renders verbatim.
        assert!(!value_may_carry_credentials(
            "user@example.com/foo-2.0.tar.gz"
        ));
    }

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
    fn scheme_relative_and_schemeless_values_are_sanitized_for_errors() {
        // A scheme-relative URL carries its authority after the
        // `//`: userinfo there strips the same way as after a scheme.
        assert_eq!(
            sanitize_url_for_error("//user:s3cret@host/path"),
            "//host/path"
        );
        assert_eq!(
            sanitize_url_for_error("//host/path?token=s3cret"),
            "//host/path?token=[redacted]"
        );
        // No scheme at all: there is no authority to strip, but a
        // credential-named query value still redacts.
        assert_eq!(
            sanitize_url_for_error("host/path?token=s3cret"),
            "host/path?token=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("host/path?token=s3cret&other=1"),
            "host/path?token=[redacted]&other=1"
        );
        // A query value that is itself a credential-bearing URL
        // (percent-encoded, as search expressions embed scmsync URLs)
        // redacts whole: the outer sanitizer cannot see the
        // credential inside the encoded value otherwise.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fuser%3As3cret-pw%40github.com%2FopenSUSE%2F%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=[redacted]&limit=1"
        );
        // A doubly encoded value redacts the same way (OCR NO-GO
        // Low 1 on 59b42c9): one decode leaves a still-encoded
        // credentialed URL, so a single-layer check misses it.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%2528scmsync%252C%2527https%253A%252F%252Fuser%253As3cret-pw%2540github.com%252FopenSUSE%252F%2527%2529&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=[redacted]&limit=1"
        );
        // The same shape without userinfo passes through unchanged.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2F%2Fgithub.com%2FopenSUSE%2F%27%29&limit=1"
        );
        // A backslash ends the authority for a scheme-relative URL
        // the same way a slash does: the credential after it redacts
        // in error form, and `evil` never becomes the host — with
        // and without a later path. A credential-free backslash path
        // normalizes to a slash, as after a scheme.
        assert_eq!(
            sanitize_url_for_error("//example.org\\user:MARKER@evil/path"),
            "//example.org/[redacted]/path"
        );
        assert_eq!(
            sanitize_url_for_error("//example.org\\user:MARKER@evil"),
            "//example.org/[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("//example.org\\path"),
            "//example.org/path"
        );
        assert!(url_has_credentials("//example.org\\user:MARKER@evil/path"));
        assert!(url_has_credentials("//example.org\\user:MARKER@evil"));
        // Audit sibling: the schemeless spelling takes the scp-like
        // strip instead, which reads the head up to the `/` and
        // strips at the last `@` — the credential goes with it.
        assert_eq!(
            sanitize_url_for_error("example.org\\user:MARKER@evil/path"),
            "evil/path"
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
            sanitize_url_for_error(
                "https:/user:secret@api.opensuse.org/build/openSUSE:Factory/standard/x86_64/vim/_log"
            ),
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
        // Sibling of the scheme-relative backslash shape: a
        // backslash after the single-slash authority is a path
        // boundary too, so the credential after it redacts in
        // error form and keeps only the username for display.
        assert_eq!(
            sanitize_url_for_error("https:/example.org\\user:MARKER@evil/path"),
            "https:/example.org/[redacted]/path"
        );
        assert_eq!(
            sanitize_url_for_display("https:/example.org\\user:MARKER@evil/path"),
            "https:/example.org/user@evil/path"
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
    fn authority_encoded_userinfo_is_stripped_from_error_urls() {
        // OCR follow-up on #1255 (head a7c9576): the authority strip
        // keyed on a literal `@`, so a percent-encoded separator
        // (`%40`, `%2540`) left the password in the string the error
        // sanitizer returned byte-identical - the free-text gate and
        // the meta validators (which compare sanitizer output to
        // input) missed it the same way.
        // Singly encoded `@`, literal and encoded `:`.
        assert_eq!(sanitize_url_for_error("//user:MARKER%40host/r"), "//host/r");
        assert_eq!(
            sanitize_url_for_error("//user%3AMARKER%40host/r"),
            "//host/r"
        );
        // Doubly encoded `@`, and doubly encoded `:` and `@`.
        assert_eq!(
            sanitize_url_for_error("//user:MARKER%2540host/r"),
            "//host/r"
        );
        assert_eq!(
            sanitize_url_for_error("//user%253AMARKER%2540host/r"),
            "//host/r"
        );
        // The same shape after a scheme, and in the malformed
        // single-slash and schemeless forms.
        assert_eq!(
            sanitize_url_for_error("https://user:MARKER%40host/r"),
            "https://host/r"
        );
        assert_eq!(
            sanitize_url_for_error("https://user%3AMARKER%2540host/r"),
            "https://host/r"
        );
        assert_eq!(
            sanitize_url_for_error("https:/user:MARKER%40host/r"),
            "https:/host/r"
        );
        assert_eq!(sanitize_url_for_error("user:MARKER%40host/r"), "host/r");
        assert_eq!(
            sanitize_url_for_error("user%3AMARKER%40host:path"),
            "host:path"
        );
        // A bare encoded username counts in the authority, like a
        // bare literal one; an encoded `@` inside the password, and
        // an empty userinfo, strip the same way.
        assert_eq!(sanitize_url_for_error("//user%40host/r"), "//host/r");
        assert_eq!(sanitize_url_for_error("//user:p%40ss%40host/r"), "//host/r");
        // Triple-encoded `@`, and an encoded `@` inside the password
        // at a different depth than the separator.
        assert_eq!(
            sanitize_url_for_error("//user:MARKER%252540host/r"),
            "//host/r"
        );
        assert_eq!(
            sanitize_url_for_error("//user:p%2540ss%40host/r"),
            "//host/r"
        );
        assert_eq!(sanitize_url_for_error("//%40host/r"), "//host/r");
        // A nested span sanitizes through the same strip.
        assert_eq!(
            sanitize_url_for_error("https://host/r/https://user:MARKER%40host/x"),
            "https://host/r/https://host/x"
        );
        // The detector the meta validators use must see the same
        // credentials.
        for url in [
            "//user:MARKER%40host/r",
            "//user%3AMARKER%40host/r",
            "//user:MARKER%2540host/r",
            "//user%253AMARKER%2540host/r",
            "https://user:MARKER%40host/r",
            "https:/user:MARKER%40host/r",
            "user:MARKER%40host/r",
            "//user%40host/r",
            "//user:MARKER%252540host/r",
        ] {
            assert!(url_has_credentials(url), "{url}");
        }
        // Controls: a literal `@` still wins - an encoded `@` after
        // it is host data, not a separator - and encoded characters
        // that are not `@` never strip.
        assert_eq!(sanitize_url_for_error("//user@ho%40st/r"), "//ho%40st/r");
        assert_eq!(sanitize_url_for_error("//ho%73t/r"), "//ho%73t/r");
        assert_eq!(
            sanitize_url_for_error("https://example.com/path%40segment"),
            "https://example.com/path%40segment"
        );
        assert_eq!(
            sanitize_url_for_error("//example.com:8080/r"),
            "//example.com:8080/r"
        );
        assert_eq!(
            sanitize_url_for_error("//host/r?next=a%40b"),
            "//host/r?next=a%40b"
        );
        assert!(!url_has_credentials("//ho%73t/r"));
        assert!(!url_has_credentials("https://example.com/path%40segment"));
    }

    #[test]
    fn authority_encoded_userinfo_keeps_only_the_username_for_display() {
        // Display keeps the username and strips the password, so an
        // encoded separator must split the same way a literal one
        // does - otherwise the password survives into display output.
        assert_eq!(
            sanitize_url_for_display("//user:MARKER%40host/r"),
            "//user@host/r"
        );
        assert_eq!(
            sanitize_url_for_display("//user%3AMARKER%40host/r"),
            "//user@host/r"
        );
        assert_eq!(
            sanitize_url_for_display("https://user:MARKER%2540host/r"),
            "https://user@host/r"
        );
        assert_eq!(
            sanitize_url_for_display("https:/user:MARKER%40host/r"),
            "https:/user@host/r"
        );
        assert_eq!(
            sanitize_url_for_display("user:MARKER%40host/r"),
            "user@host/r"
        );
        assert_eq!(
            sanitize_url_for_display("//user:p%2540ss%40host/r"),
            "//user@host/r"
        );
        // A bare encoded username is kept, like a bare literal one;
        // an empty username drops the whole userinfo.
        assert_eq!(
            sanitize_url_for_display("//user%40host/r"),
            "//user%40host/r"
        );
        assert_eq!(sanitize_url_for_display("//%3AMARKER%40host/r"), "//host/r");
        // A doubly encoded segment decodes to the same credentialed
        // URL, so display strips its password and re-encodes it.
        assert_eq!(
            sanitize_url_for_display("https://host/r/user%253AMARKER%2540host"),
            "https://host/r/user%40host"
        );
        // Controls: a literal `@` still wins, and a bare literal
        // username is kept.
        assert_eq!(
            sanitize_url_for_display("//user@ho%40st/r"),
            "//user@ho%40st/r"
        );
        assert_eq!(sanitize_url_for_display("//user@host/r"), "//user@host/r");
    }

    #[test]
    fn authority_encoded_userinfo_is_redacted_in_free_text() {
        // The `//` gate checked only a literal `@` in the authority,
        // so an encoded separator left the whole span in the line -
        // and wholesale sanitize returned it byte-identical.
        assert_eq!(
            redact_credentials_in_text("see //user:MARKER%40host/r end"),
            "see //host/r end"
        );
        assert_eq!(
            redact_credentials_in_text("see //user%3AMARKER%2540host/r end"),
            "see //host/r end"
        );
        // A bare schemeless span with an encoded separator redacts
        // the same way as its literal twin.
        assert_eq!(
            redact_credentials_in_text("fetch user:MARKER%40host/repo now"),
            "fetch host/repo now"
        );
        assert_eq!(
            redact_credentials_in_text("fetch user%3AMARKER%40host/repo now"),
            "fetch host/repo now"
        );
        // A triple-slash span redacts through the same strip
        // (its userinfo lands in a path segment for the gate).
        assert_eq!(
            redact_credentials_in_text("see ///user:MARKER%40host/r end"),
            "see ///host/r end"
        );
        // The `url=` key survives an encoded separator, and an
        // encoded `=` bounds the span the same way a literal one
        // does.
        assert_eq!(
            redact_credentials_in_text("fetch url=user:MARKER%40host/repo now"),
            "fetch url=host/repo now"
        );
        assert_eq!(
            redact_credentials_in_text("fetch url%3Duser%3AMARKER%40host/repo now"),
            "fetch url%3Dhost/repo now"
        );
        // Controls: a literal `@` still wins, and an encoded `@`
        // that is not a separator leaves the span alone.
        assert_eq!(
            redact_credentials_in_text("see //user@ho%40st/r end"),
            "see //ho%40st/r end"
        );
        assert_eq!(
            redact_credentials_in_text("see //ho%73t/r for details"),
            "see //ho%73t/r for details"
        );
    }

    #[test]
    fn authority_helpers_see_encoded_userinfo() {
        assert_eq!(sanitize_authority_for_error("user:MARKER%40host"), "host");
        assert_eq!(sanitize_authority_for_error("user:MARKER%2540host"), "host");
        assert_eq!(sanitize_authority_for_error("user@ho%40st"), "ho%40st");
        assert_eq!(sanitize_authority_for_error("host"), "host");
        assert!(!is_bare_authority("user:MARKER%40host"));
        assert!(!is_bare_authority("user%3AMARKER%2540host"));
        assert!(is_bare_authority("api.opensuse.org"));
        // An encoded @ with no literal @ is host text, not
        // userinfo: it must not strip to the spoofed host.
        assert_eq!(
            normalize_authority("github.com%40src.opensuse.org", "https"),
            "github.com%40src.opensuse.org"
        );
        assert_eq!(normalize_authority("user%40evil@host", "https"), "host");
        // The authority ends at a query/fragment delimiter:
        // what follows it is not userinfo naming another host.
        assert_eq!(
            normalize_authority("github.com#@src.opensuse.org", "https"),
            "github.com"
        );
        assert_eq!(
            normalize_authority("github.com?@src.opensuse.org", "https"),
            "github.com"
        );
        assert_eq!(normalize_authority("user@host:443", "https"), "host");
        assert_eq!(normalize_authority("git@host:22", "ssh"), "host");
        assert_eq!(normalize_authority("host:9418", "git"), "host");
        assert_eq!(normalize_authority("git@host:2222", "ssh"), "host:2222");
    }

    #[test]
    fn doubly_encoded_credentialed_segments_redact_in_error_urls() {
        // plusky CR7 (6383867335) + CR8 (6384079529) + CR 6384340219
        // on #1255: a path or fragment segment that decodes, one
        // layer at a time, to a credentialed URL must redact
        // wholesale - a single decode leaves `%3A`/`%40` in place,
        // so a single-layer check misses it and the password
        // (MARKER) survives into error output.
        assert_eq!(
            sanitize_url_for_error("https://api.example/r/user%253AMARKER%2540host"),
            "https://api.example/r/[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r/https%253A%252F%252Fu%253AMARKER%2540evil"),
            "https://host/r/[redacted]"
        );
        // The same shape in the fragment redacts the same way.
        assert_eq!(
            sanitize_url_for_error("https://host/r#https%253A%252F%252Fu%253AMARKER%2540evil"),
            "https://host/r#[redacted]"
        );
        // The detector the meta validators use must see the same
        // credentials, or validate_meta_url/scmsync would accept
        // them (src/obs/meta.rs:777,794).
        assert!(url_has_credentials(
            "https://api.example/r/user%253AMARKER%2540host"
        ));
        assert!(url_has_credentials(
            "https://host/r/https%253A%252F%252Fu%253AMARKER%2540evil"
        ));
        // No credential, no redaction: a doubly encoded segment
        // that decodes to a plain value, and a singly encoded
        // bare username with no password, both pass through.
        assert_eq!(
            sanitize_url_for_error("https://host/r/foo%2520bar"),
            "https://host/r/foo%2520bar"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r/user%2540host"),
            "https://host/r/user%2540host"
        );
    }

    #[test]
    fn nested_credential_query_segments_redact_in_error_urls() {
        // plusky CR (6384912350) on #1255: the decoded predicate
        // checked only userinfo, so a nested URL carrying a
        // credential query instead of userinfo passed through:
        // `https://host/r/https%253A%252F%252Fevil%253Ftoken%253DMARKER`
        // decodes to a segment containing `https://evil?token=<redacted>`,
        // which neither authority check sees, and the original
        // segment was retained. The marker must not survive.
        assert_eq!(
            sanitize_url_for_error("https://host/r/https%253A%252F%252Fevil%253Ftoken%253DMARKER"),
            "https://host/r/[redacted]"
        );
        // Singly encoded: the same shape, one layer only.
        assert_eq!(
            sanitize_url_for_error("https://host/r/https%3A%2F%2Fevil%3Ftoken%3DMARKER"),
            "https://host/r/[redacted]"
        );
        // The fragment gets the same treatment, for a credential
        // query and for a credential fragment value in the decoded URL.
        assert_eq!(
            sanitize_url_for_error("https://host/r#https%253A%252F%252Fevil%253Ftoken%253DMARKER"),
            "https://host/r#[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r/https%253A%252F%252Fevil%2523token%253DMARKER"),
            "https://host/r/[redacted]"
        );
        // A nested URL in a query value redacts through the same
        // predicate.
        assert_eq!(
            sanitize_url_for_error(
                "https://host/r?next=https%253A%252F%252Fevil%253Ftoken%253DMARKER"
            ),
            "https://host/r?next=[redacted]"
        );
        // The detector the meta validators use must see the same
        // credentials, or validate_meta_url/scmsync would accept
        // them (src/obs/meta.rs:777,794).
        assert!(url_has_credentials(
            "https://host/r/https%253A%252F%252Fevil%253Ftoken%253DMARKER"
        ));
        // Non-sensitive query control: a nested URL carrying a plain
        // query value passes through unchanged, singly and doubly
        // encoded, and the validators accept it.
        assert_eq!(
            sanitize_url_for_error("https://host/r/https%253A%252F%252Fevil%253Fnext%253Dbar"),
            "https://host/r/https%253A%252F%252Fevil%253Fnext%253Dbar"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r/https%3A%2F%2Fevil%3Fnext%3Dbar"),
            "https://host/r/https%3A%2F%2Fevil%3Fnext%3Dbar"
        );
        assert!(!url_has_credentials(
            "https://host/r/https%253A%252F%252Fevil%253Fnext%253Dbar"
        ));
        // Display keeps the shape but the marker is gone: the
        // decoded nested URL's credential query value redacts.
        assert_eq!(
            sanitize_url_for_display(
                "https://host/r/https%253A%252F%252Fevil%253Ftoken%253DMARKER"
            ),
            "https://host/r/https:%252F%252Fevil%253Ftoken%253D%255Bredacted%255D"
        );
        assert_eq!(
            sanitize_url_for_display("https://host/r/https%253A%252F%252Fevil%253Fnext%253Dbar"),
            "https://host/r/https%253A%252F%252Fevil%253Fnext%253Dbar"
        );
        // One level deeper: the decoded nested URL's credential
        // query sits in a query value, not in its own query - the
        // pair name is plain, but the value decodes to a
        // credential-query URL.
        assert_eq!(
            sanitize_url_for_error(
                "https://host/r/https%253A%252F%252Fhost2%252Fr%253Fnext%253Dhttps%253A%252F%252Fevil%253Ftoken%253DMARKER"
            ),
            "https://host/r/[redacted]"
        );
        assert!(url_has_credentials(
            "https://host/r/https%253A%252F%252Fhost2%252Fr%253Fnext%253Dhttps%253A%252F%252Fevil%253Ftoken%253DMARKER"
        ));
        // Control: a nested URL whose query value is a plain URL
        // passes through unchanged.
        assert_eq!(
            sanitize_url_for_error(
                "https://host/r/https%253A%252F%252Fhost2%252Fr%253Fnext%253Dhttps%253A%252F%252Fexample.org"
            ),
            "https://host/r/https%253A%252F%252Fhost2%252Fr%253Fnext%253Dhttps%253A%252F%252Fexample.org"
        );
        // Free text: a scheme-relative URL with a credential query
        // and no `@` redacts the same way; a non-sensitive query
        // passes through.
        assert_eq!(
            redact_credentials_in_text("see //evil?token=MARKER here"),
            "see //evil?token=[redacted] here"
        );
        assert_eq!(
            redact_credentials_in_text("see //evil?next=bar here"),
            "see //evil?next=bar here"
        );
    }

    #[test]
    fn nested_url_must_not_win_over_outer_authority() {
        // A `://` inside the path or query belongs to a nested URL:
        // treating it as the scheme leaves the outer authority's
        // credentials in place.
        assert_eq!(
            sanitize_url_for_error("//user:MARKER@host/path?next=https://example.org"),
            "//host/path?next=https://example.org"
        );
        assert_eq!(
            sanitize_url_for_error("https://user:MARKER@host/path?next=https://example.org"),
            "https://host/path?next=https://example.org"
        );
        // The nested URL keeps its own (credential-free) shape.
        assert_eq!(
            sanitize_url_for_error("//host/path?next=https://example.org"),
            "//host/path?next=https://example.org"
        );
    }

    #[test]
    fn malformed_single_slash_scheme_url_is_stripped_for_errors() {
        // A malformed single-slash URL carries its authority after
        // the one slash: the scp-like strip cannot see it (its head,
        // `https:`, holds no `@`).
        assert_eq!(
            sanitize_url_for_error("https:/user:MARKER@host/repo"),
            "https:/host/repo"
        );
        assert_eq!(
            sanitize_url_for_error("https:/user@host/repo"),
            "https:/host/repo"
        );
        // No userinfo: a plain single-slash path passes through.
        assert_eq!(
            sanitize_url_for_error("https:/path/to/file"),
            "https:/path/to/file"
        );
        // A drive-letter path is not a scheme: it passes through.
        assert_eq!(sanitize_url_for_error("C:/user@host"), "C:/user@host");
    }

    #[test]
    fn scheme_relative_and_schemeless_match_values_are_redacted() {
        // The scmsync-prefix search accepts a scheme-relative or
        // schemeless prefix, so the decoded match value can carry a
        // credential with no `://` in it at all.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27%2F%2Fuser%3AMARKER%40host%2Frepo%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=[redacted]&limit=1"
        );
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27user%3AMARKER%40host%2Frepo%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=[redacted]&limit=1"
        );
        // A `!` in the password must not hide the credential: the
        // scan does not stop at a character the password happens
        // to hold. The malformed single-slash form redacts too.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27user%3Apa%21MARKER%40host%2Frepo%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=[redacted]&limit=1"
        );
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2Fuser%3Apa%21MARKER%40host%2Frepo%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=[redacted]&limit=1"
        );
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27https%3A%2Fuser%3AMARKER%40host%2Frepo%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=[redacted]&limit=1"
        );
        // A bare username is not a credential: it passes through.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27user%40host%2Frepo%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27user%40host%2Frepo%27%29&limit=1"
        );
        // No userinfo at all: unchanged.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27%2F%2Fhost%2Frepo%27%29&limit=1"
            ),
            "https://api.opensuse.org/search/project/id?match=starts-with%28scmsync%2C%27%2F%2Fhost%2Frepo%27%29&limit=1"
        );
    }

    #[test]
    fn url_path_names_the_path_for_scheme_relative_and_schemeless_urls() {
        // The debug channel prints `url_path`, so a scheme-relative
        // URL with a nested `://` in the query must still name its
        // real path — not `/`, and never the credential.
        assert_eq!(
            url_path("//user:MARKER@host/path?next=https://example.org"),
            "/path?next=https://example.org"
        );
        assert_eq!(
            url_path("host/path?next=https://example.org"),
            "/path?next=https://example.org"
        );
        assert_eq!(url_path("//host/path"), "/path");
        // A malformed single-slash URL names its path too, with the
        // userinfo stripped; a query-only value names `/`.
        assert_eq!(url_path("https:/user:MARKER@host/repo"), "/host/repo");
        assert_eq!(url_path("host?next=https://example.org"), "/");
    }

    #[test]
    fn authority_userinfo_is_stripped_for_error_hosts() {
        // A `url_host` result carries the authority verbatim,
        // userinfo included: the host named in an error must strip
        // it the same way the whole URL does.
        assert_eq!(
            sanitize_authority_for_error("user:secret@example.com"),
            "example.com"
        );
        // A password containing `@` strips at the last one (RFC 3986),
        // the same rule as `sanitize_url_for_error`.
        assert_eq!(
            sanitize_authority_for_error("user:p@ss@example.com:8443"),
            "example.com:8443"
        );
        assert_eq!(
            sanitize_authority_for_error("example.com:8443"),
            "example.com:8443"
        );
        assert_eq!(sanitize_authority_for_error("example.com"), "example.com");
    }

    #[test]
    fn schemeless_password_carrying_urls_are_stripped_for_errors() {
        // A schemeless URL can still carry a password in its
        // userinfo (`user:pass@host/...`): the credential must not
        // survive sanitization just because there is no scheme.
        assert_eq!(
            sanitize_url_for_error("user:s3cret@github.com/openSUSE/"),
            "github.com/openSUSE/"
        );
        assert_eq!(
            sanitize_url_for_error("user:p@ss@github.com/openSUSE/"),
            "github.com/openSUSE/"
        );
        // No `@` before the first `/`: a local path or host:port
        // passes through unchanged.
        assert_eq!(
            sanitize_url_for_error("example.com:pool/repo.git"),
            "example.com:pool/repo.git"
        );
    }

    #[test]
    fn opaque_scheme_url_strips_userinfo() {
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
    fn mailto_and_tel_password_forms_strip_in_all_sanitizers() {
        // OCR on the libraries redo: a `:` between the scheme
        // colon and the `@` is a `user:pass@` credential wearing
        // a `mailto:`/`tel:` prefix, not an address — a valid
        // mailto addr-spec (RFC 6068) has no `:` before the `@`,
        // and a tel subscriber (RFC 3966) has neither. The
        // password must not survive in error, display, or
        // free-text output, and the URL must read as credentialed.
        for bad in [
            "mailto:user:MARKER@example.com",
            "tel:user:MARKER@example.com",
        ] {
            assert_eq!(sanitize_url_for_error(bad), "example.com", "{bad}");
            assert!(url_has_credentials(bad), "{bad}");
            let free = format!("failed {bad} end");
            assert_eq!(
                redact_credentials_in_text(&free),
                "failed example.com end",
                "{bad}"
            );
        }
        // Display keeps the username and strips only the password.
        assert_eq!(
            sanitize_url_for_display("mailto:user:MARKER@example.com"),
            "mailto:user@example.com"
        );
        assert_eq!(
            sanitize_url_for_display("tel:user:MARKER@example.com"),
            "tel:user@example.com"
        );
        // A `data:` value keeps the shape-only check: its content
        // is arbitrary, and the segment redaction catches the
        // credential inside it.
        assert_eq!(
            sanitize_url_for_error("data:text/plain,user:MARKER@example.com"),
            "data:text/[redacted]"
        );
    }

    #[test]
    fn display_strips_password_for_zero_slash_non_special_schemes() {
        // OCR on the libraries redo: the display path kept the
        // password for `scheme:user:pass@host/path` when the scheme
        // is non-special and carries no slashes, while the error
        // path strips the identical string. The username stays.
        for (input, display) in [
            ("ssh:user:MARKER@host/path", "ssh:user@host/path"),
            ("git:user:MARKER@host/path", "git:user@host/path"),
            ("ftps:user:MARKER@host/path", "ftps:user@host/path"),
        ] {
            assert_eq!(sanitize_url_for_display(input), display, "{input}");
            assert_eq!(sanitize_url_for_error(input), "host/path", "{input}");
        }
        // A bare username on a non-special scheme has the same
        // ambiguous shape as the credential above, so it strips
        // conservatively (plusky CR on #1264): only a username the
        // single-slash arm kept — because it stripped a password
        // there — stays, as in the `user:MARKER@` rows above. A
        // special scheme's bare username still stays; see
        // `zero_slash_and_backslash_special_scheme_spellings_strip_userinfo`.
        assert_eq!(
            sanitize_url_for_display("ssh:user@host/path"),
            "ssh@host/path"
        );
        assert_eq!(
            sanitize_url_for_display("git:user@host/path"),
            "git@host/path"
        );
    }

    #[test]
    fn display_strips_bare_git_credential_and_keeps_explicit_git_control() {
        // Plusky CR on #1264: a bare username that happens to be a
        // scheme name (`git:MARKER@example.org/owner/repo`) exposed
        // the credential — the first pass finds no password
        // separator after the colon, and the scp-like pass exempted
        // the `git` prefix. The ambiguous form strips
        // conservatively; the explicit `git://` control is a real
        // authority URL and stays.
        assert_eq!(
            sanitize_url_for_display("git:MARKER@example.org/owner/repo"),
            "git@example.org/owner/repo"
        );
        assert_eq!(
            sanitize_url_for_display("git://git@example.org/owner/repo"),
            "git://git@example.org/owner/repo"
        );
        // A bare username on a non-special scheme strips the same
        // way: `ssh:user@host` and `git:user@host` have the same
        // ambiguous shape as the credential above, so they lose the
        // username rather than risk exposing one. The single-slash
        // pass still owns the `scheme:user:pass@` form, so a
        // password stripped there keeps its username.
        assert_eq!(
            sanitize_url_for_display("ssh:user@host/path"),
            "ssh@host/path"
        );
        assert_eq!(
            sanitize_url_for_display("git:user@host/path"),
            "git@host/path"
        );
        // The error path already strips the identical string, and
        // free text redacts it too.
        assert_eq!(
            sanitize_url_for_error("git:MARKER@example.org/owner/repo"),
            "example.org/owner/repo"
        );
        assert_eq!(
            redact_credentials_in_text("see git:MARKER@example.org/owner/repo here"),
            "see example.org/owner/repo here"
        );
        // A scheme token corrupted with a WHATWG-ignored character
        // (tab/CR/LF, leading/trailing space) is not a special
        // scheme: the schemeless head has no URL scheme for WHATWG
        // to normalize, so the corrupted spelling must not read as
        // one — the password-shaped token strips in display the
        // same way it does in error form (OCR NO-GO on 77a3364).
        for (input, display) in [
            ("ht\ttps:user@host/path", "ht\ttps@host/path"),
            ("ht\ntps:user@host/path", "ht\ntps@host/path"),
            ("ht\rtps:user@host/path", "ht\rtps@host/path"),
            (" https:user@host/path", " https@host/path"),
            ("https :user@host/path", "https @host/path"),
        ] {
            assert_eq!(sanitize_url_for_display(input), display, "{input}");
            assert_eq!(sanitize_url_for_error(input), "host/path", "{input}");
        }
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
        // not an authority URL, so the single-slash strip leaves
        // it — but the scp-like strip then strips the bare
        // `user:pass@` head, so the scheme prefix drops with it.
        assert_eq!(
            sanitize_url_for_error("ssh:user:MARKER@host/path"),
            "host/path"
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
        // Display strips the password here too, keeping the
        // username — the error path strips the identical string,
        // so the two contracts must agree (OCR on the libraries
        // redo).
        assert_eq!(
            sanitize_url_for_display("ssh:user:SECRET@host/path"),
            "ssh:user@host/path"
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
        // A non-special scheme with extra slashes still names
        // its authority past them, so the userinfo strips
        // like any other scheme's: the error contract strips
        // credentials, it does not preserve a non-special
        // scheme's path spelling.
        assert_eq!(
            sanitize_url_for_error("custom:///user:MARKER@host:bad/path"),
            "custom:///host:bad/path"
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
    fn malformed_inputs_strip_credentials_in_both_sanitizers() {
        // plusky CR 6390438699 on the libraries redo: three
        // malformed-input paths that kept MARKER in both sanitizers.
        // (1) A `://` in the query must not select the scheme
        // branch: dispatch is on the leading scheme and its own
        // separator run, so the single-slash strip reads the real
        // authority.
        assert_eq!(
            sanitize_url_for_error("https:/user:MARKER@host:bad/path?next=https://example.org"),
            "https:/host:bad/path?next=https://example.org"
        );
        assert_eq!(
            sanitize_url_for_display("https:/user:MARKER@host:bad/path?next=https://example.org"),
            "https:/user@host:bad/path?next=https://example.org"
        );
        // (2) An ignored tab, carriage return, or line feed between
        // the slashes must not hide the authority from the raw
        // fallback — in either sanitizer.
        for sep in ['\t', '\r', '\n'] {
            let input = format!("https://{sep}/user:MARKER@host:bad/path");
            assert_eq!(
                sanitize_url_for_error(&input),
                format!("https://{sep}/host:bad/path"),
                "ignored {sep:?} in error form"
            );
            assert_eq!(
                sanitize_url_for_display(&input),
                format!("https://{sep}/user@host:bad/path"),
                "ignored {sep:?} in display form"
            );
        }
        // The same ignored characters between the scheme colon and
        // the separator run, and before a single slash, hide nothing
        // either.
        assert_eq!(
            sanitize_url_for_error("https:\t//user:MARKER@host:bad/path"),
            "https:\t//host:bad/path"
        );
        assert_eq!(
            sanitize_url_for_error("https:\t/user:MARKER@host/path"),
            "https:\t/host/path"
        );
        // (3) A backslash path is a real path: the slash drops only
        // when the serialized path is exactly `/` and the original
        // had no path.
        assert_eq!(
            sanitize_url_for_error("https://example.org\\path"),
            "https://example.org/path"
        );
        assert_eq!(
            sanitize_url_for_display("https://example.org\\path"),
            "https://example.org/path"
        );
        assert_eq!(
            sanitize_url_for_error("https://example.org\\path?x=1"),
            "https://example.org/path?x=1"
        );
        // ORIG-B: the same query-`://` shape with a zero-slash
        // spelling — the leading scheme owns the dispatch, so the
        // credential strips (error) or keeps only the username
        // (display) instead of leaving MARKER behind.
        assert_eq!(
            sanitize_url_for_error("https:/user:MARKER@host:bad/path?x=://example.org"),
            "https:/host:bad/path?x=://example.org"
        );
        assert_eq!(
            sanitize_url_for_display("https:/user:MARKER@host:bad/path?x=://example.org"),
            "https:/user@host:bad/path?x=://example.org"
        );
        // A backslash ends the authority for a special scheme, the
        // same way a slash does: the nested credential after it
        // redacts in error form and keeps only the username for
        // display, and `evil` never becomes the host.
        assert_eq!(
            sanitize_url_for_error("https://example.org\\user:pass@evil/path"),
            "https://example.org/[redacted]/path"
        );
        assert_eq!(
            sanitize_url_for_display("https://example.org\\user:pass@evil/path"),
            "https://example.org/user@evil/path"
        );
        // Free text inherits all three through the error sanitizer.
        assert_eq!(
            redact_credentials_in_text(
                "clone https:/user:MARKER@host:bad/path?next=https://example.org failed"
            ),
            "clone https:/host:bad/path?next=https://example.org failed"
        );
        assert_eq!(
            redact_credentials_in_text("clone https://\t/user:MARKER@host:bad/path failed"),
            "clone https://\t/host:bad/path failed"
        );
        assert_eq!(
            redact_credentials_in_text("see https://example.org\\path here"),
            "see https://example.org/path here"
        );
        // Carried OCR low: free text must find credential spellings
        // with no `://` at all — zero-slash, single-slash, and
        // backslash spellings.
        assert_eq!(
            redact_credentials_in_text("see https:user:MARKER@host/path here"),
            "see https:host/path here"
        );
        assert_eq!(
            redact_credentials_in_text("see https:/user:MARKER@host/path here"),
            "see https:/host/path here"
        );
        assert_eq!(
            redact_credentials_in_text("see https:\\\\user:MARKER@host\\path here"),
            "see https:\\\\host\\path here"
        );
        // Prose with no URL shape still passes through unchanged.
        assert_eq!(
            redact_credentials_in_text("error: something failed at 12:30"),
            "error: something failed at 12:30"
        );
        assert_eq!(
            redact_credentials_in_text("see C:\\Users\\repo here"),
            "see C:\\Users\\repo here"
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
        // So are credential-named fragment values.
        assert_eq!(
            sanitize_url_for_display("https://example.com/path#token=MARKER"),
            "https://example.com/path#token=[redacted]"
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
    fn scheme_relative_urls_are_redacted_in_free_text() {
        // Git stderr can name a scheme-relative remote: the `://`
        // scan alone misses it, leaving the credential in the line.
        assert_eq!(
            redact_credentials_in_text(
                "fatal: unable to access '//user:pass@example.com/pool/repo.git/': The requested URL returned error: 403"
            ),
            "fatal: unable to access '//example.com/pool/repo.git/': The requested URL returned error: 403"
        );
        // No `@` in the authority: not a credential URL, left alone.
        assert_eq!(
            redact_credentials_in_text("see //example.com/pool/repo for details"),
            "see //example.com/pool/repo for details"
        );
        // A nested `://` after a credential-free `//` still redacts.
        assert_eq!(
            redact_credentials_in_text("//example.com/p?next=https://user:pass@evil.example/x"),
            "//example.com/p?next=https://evil.example/x"
        );
        // A backslash after the authority hides nothing: the
        // credential after it redacts, with and without a later path.
        assert_eq!(
            redact_credentials_in_text(
                "fatal: unable to access '//example.org\\user:MARKER@evil/path': The requested URL returned error: 403"
            ),
            "fatal: unable to access '//example.org/[redacted]/path': The requested URL returned error: 403"
        );
        assert_eq!(
            redact_credentials_in_text(
                "fatal: unable to access '//example.org\\user:MARKER@evil': The requested URL returned error: 403"
            ),
            "fatal: unable to access '//example.org/[redacted]': The requested URL returned error: 403"
        );
    }

    #[test]
    fn encoded_credentialed_segments_are_redacted_in_free_text() {
        // OCR de988a0 NO-GO: the `//` gate checked only the literal
        // authority `@` and literal credential-named pairs, so a
        // percent-encoded credentialed segment survived verbatim —
        // the rescan can only find literal `://`/`@`, which an
        // encoded segment has none of.
        // Doubly encoded credential-query URL in a path segment.
        assert_eq!(
            redact_credentials_in_text(
                "see //host/r/https%253A%252F%252Fevil%253Ftoken%253DMARKER end"
            ),
            "see //host/r/[redacted] end"
        );
        // Singly encoded twin.
        assert_eq!(
            redact_credentials_in_text("see //host/r/https%3A%2F%2Fevil%3Ftoken%3DMARKER end"),
            "see //host/r/[redacted] end"
        );
        // Doubly encoded userinfo twin (the CR7/CR8 shape).
        assert_eq!(
            redact_credentials_in_text("see //host/r/user%253AMARKER%2540host end"),
            "see //host/r/[redacted] end"
        );
        // Encoded credential-query URL in the span's query value.
        assert_eq!(
            redact_credentials_in_text(
                "see //host/r?next=https%253A%252F%252Fevil%253Ftoken%253DMARKER end"
            ),
            "see //host/r?next=[redacted] end"
        );
        // Control: a literal nested URL keeps the rescan shape —
        // only its credential redacts, not the whole nested URL.
        assert_eq!(
            redact_credentials_in_text("//example.com/p?next=https://user:pass@evil.example/x"),
            "//example.com/p?next=https://evil.example/x"
        );
        // Control: a non-credential encoded segment passes through.
        assert_eq!(
            redact_credentials_in_text("see //host/r/https%253A%252F%252Fexample.org%252Fdocs end"),
            "see //host/r/https%253A%252F%252Fexample.org%252Fdocs end"
        );
        // Siblings the same gate covers: a literal `/` inside the
        // encoded query value, an encoded fragment segment, an
        // encoded value as the second pair, a triple-encoded segment.
        assert_eq!(
            redact_credentials_in_text(
                "see //host/r?next=https%253A%252F%252Fevil/x%253Ftoken%253DMARKER end"
            ),
            "see //host/r?next=[redacted] end"
        );
        assert_eq!(
            redact_credentials_in_text(
                "see //host/r#https%253A%252F%252Fevil%253Ftoken%253DMARKER end"
            ),
            "see //host/r#[redacted] end"
        );
        assert_eq!(
            redact_credentials_in_text(
                "see //host/r?foo=bar&next=https%253A%252F%252Fevil%253Ftoken%253DMARKER end"
            ),
            "see //host/r?foo=bar&next=[redacted] end"
        );
        assert_eq!(
            redact_credentials_in_text(
                "see //host/r/https%25253A%25252F%25252Fevil%25253Ftoken%25253DMARKER end"
            ),
            "see //host/r/[redacted] end"
        );
    }

    #[test]
    fn bare_schemeless_spans_are_redacted_in_free_text() {
        // A schemeless credential span has no `://` or `//` to
        // anchor on, but it is a URL all the same: the `:` before
        // the `@` marks the password, whatever characters it holds.
        assert_eq!(
            redact_credentials_in_text(
                "fatal: unable to access 'user:pa!MARKER@host/repo': The requested URL returned error: 403"
            ),
            "fatal: unable to access 'host/repo': The requested URL returned error: 403"
        );
        // Unquoted, space-bounded: the same span redacts.
        assert_eq!(
            redact_credentials_in_text("fetch user:pa!MARKER@host/repo now"),
            "fetch host/repo now"
        );
        // A bare username and an email have no `:` before the `@`:
        // not credentials, left alone.
        assert_eq!(
            redact_credentials_in_text("see git@host/repo for details"),
            "see git@host/repo for details"
        );
        assert_eq!(
            redact_credentials_in_text("contact bob@example.com at 10:30"),
            "contact bob@example.com at 10:30"
        );
        // A `:` in an earlier token does not condemn a later bare
        // username: the token is bounded by its delimiters.
        assert_eq!(
            redact_credentials_in_text("at 10:30, see git@host/repo"),
            "at 10:30, see git@host/repo"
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
            sanitize_url_for_error(
                "https://api.opensuse.org/person/scarabeus_iv/token?cmd=create&operation=workflow&scm_token=ghp_scm_pat"
            ),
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
    fn encoded_credential_pair_names_redact() {
        // OCR GO verdict (geectl-1255-a7c9576.json, MEDIUM): a
        // percent-encoded credential pair NAME leaks verbatim - the
        // pair check compares the raw name, so `%74oken` never
        // matches `token` and the secret survives both sanitizers.
        // The name must be compared decode-aware, at the shared
        // pair check, so every spelling below redacts its value
        // while keeping the (encoded) name.
        // Query, scheme-relative and scheme URLs, singly encoded.
        assert_eq!(
            sanitize_url_for_error("//host/r?%74oken=MARKER"),
            "//host/r?%74oken=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r?%74oken=MARKER"),
            "https://host/r?%74oken=[redacted]"
        );
        // Fragment pairs redact the same way as query pairs.
        assert_eq!(
            sanitize_url_for_error("//host/r#%74oken=MARKER"),
            "//host/r#%74oken=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r#%74oken=MARKER"),
            "https://host/r#%74oken=[redacted]"
        );
        // Doubly encoded name: `%2574oken` peels to `%74oken`,
        // then to `token`.
        assert_eq!(
            sanitize_url_for_error("//host/r?%2574oken=MARKER"),
            "//host/r?%2574oken=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r?%2574oken=MARKER"),
            "https://host/r?%2574oken=[redacted]"
        );
        // Mixed-case hex and another stem (`secret`) decode the
        // same way.
        assert_eq!(
            sanitize_url_for_error("https://host/r?%74OKen=MARKER"),
            "https://host/r?%74OKen=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r?%73ecret=MARKER"),
            "https://host/r?%73ecret=[redacted]"
        );
        // Only the credential-named pair redacts; the neighbour
        // passes through unchanged.
        assert_eq!(
            sanitize_url_for_error("https://host/r?%74oken=MARKER&next=bar"),
            "https://host/r?%74oken=[redacted]&next=bar"
        );
        // The detector the meta validators use must see the same
        // credential, or validate_meta_url/scmsync would accept it.
        assert!(url_has_credentials("//host/r?%74oken=MARKER"));
        assert!(url_has_credentials("https://host/r?%74oken=MARKER"));
        // Free text: the `//` gate and the scheme arm must both
        // sanitize the span instead of copying it verbatim.
        assert_eq!(
            redact_credentials_in_text("see //host/r?%74oken=MARKER end"),
            "see //host/r?%74oken=[redacted] end"
        );
        assert_eq!(
            redact_credentials_in_text("see //host/r#%74oken=MARKER end"),
            "see //host/r#%74oken=[redacted] end"
        );
        assert_eq!(
            redact_credentials_in_text("see https://host/r?%74oken=MARKER end"),
            "see https://host/r?%74oken=[redacted] end"
        );
        // Display shares the pair check, so it redacts too.
        assert_eq!(
            sanitize_url_for_display("https://host/r?%74oken=MARKER"),
            "https://host/r?%74oken=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_display("//host/r?%74oken=MARKER"),
            "//host/r?%74oken=[redacted]"
        );
        // Boundaries the OCR probed as already redacting (D8, D5):
        // an encoded name over an encoded credentialed value, and
        // an encoded name inside a decoded nested URL.
        assert_eq!(
            sanitize_url_for_error(
                "//host/r?%74oken=https%253A%252F%252Fuser%253As3cret%2540evil.example%252Fx"
            ),
            "//host/r?%74oken=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r/https%253A%252F%252Fevil%253Ftoken%253DMARKER"),
            "https://host/r/[redacted]"
        );
        // Controls: a plain query and an encoded name that decodes
        // to no credential stem pass through unchanged.
        assert_eq!(
            sanitize_url_for_error("https://host/r?next=bar"),
            "https://host/r?next=bar"
        );
        assert_eq!(
            sanitize_url_for_error("https://host/r?%63ontent=hello"),
            "https://host/r?%63ontent=hello"
        );
        assert!(!url_has_credentials("https://host/r?%63ontent=hello"));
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
        // repo URL the scmsync search sends.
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
    fn nested_encoding_peeling_is_bounded_and_fails_closed() {
        // A deeply nested encoding redacts in bounded time: peeling
        // stops at the layer cap and the value fails closed there
        // instead of costing a scan per layer.
        let mut nested = "https%3A%2F%2Fuser%3AMARKERpw%40host.example%2Fx".to_string();
        for _ in 0..2000 {
            nested = nested.replace('%', "%25");
        }
        let start = std::time::Instant::now();
        let redacted =
            redact_credentials_in_text(&format!("see https://host.example/r/{nested} end"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert!(!redacted.contains("MARKER"), "{redacted}");
        let displayed = sanitize_url_for_display(&format!("https://host.example/r/{nested}"));
        assert!(!displayed.contains("MARKER"), "{displayed}");
        // A nested-encoded authority past the cap strips whole.
        let mut authority = "user%3AMARKERpw%40host.example".to_string();
        for _ in 0..100 {
            authority = authority.replace('%', "%25");
        }
        let redacted = redact_credentials_in_text(&format!("see https://{authority}/x end"));
        assert!(!redacted.contains("MARKER"), "{redacted}");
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

    #[test]
    fn xpath_match_value_with_leading_at_name_redacts() {
        // plusky CR4-1: the first `@` in the package/project XPath
        // is in `contains(@name,...)` before the colon of the
        // credential: scanning only to the first `@` leaves the
        // encoded match in HTTP errors and debug output.
        for prefix in ["user%3Apa%21MARKER%40host", "user%3AMARKER%40host"] {
            let url = format!(
                "http://127.0.0.1/search?match=contains%28%40name%2C%27{prefix}%27%29%20or%20contains%28title%2C%27{prefix}%27%29"
            );
            let sanitized = sanitize_url_for_error(&url);
            assert!(!sanitized.contains("MARKER"), "{sanitized}");
            assert!(sanitized.contains("match=[redacted]"), "{sanitized}");
            assert!(sanitized.contains("127.0.0.1"), "{sanitized}");
        }
    }

    #[test]
    fn scp_fallback_never_searches_past_the_query_boundary() {
        // plusky CR4-2: the SCP fallback bounded the authority at
        // the first `/` only, so an `@` in the query value stripped
        // the `?token=` name and the secret survived.
        assert_eq!(
            sanitize_url_for_error("host?token=alice@MARKER"),
            "host?token=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error("host?token=foo@MARKER/repo"),
            "host?token=[redacted]"
        );
        // A plain token value with no `@` still redacts by name.
        assert_eq!(
            sanitize_url_for_error("host?token=MARKER"),
            "host?token=[redacted]"
        );
    }

    #[test]
    fn free_text_userinfo_with_equals_in_password_redacts() {
        // plusky CR4-3: the free-text scan treated `=` as a
        // delimiter, so `user:pa=MARKER@host` lost its colon from
        // the candidate and passed through unchanged.
        let text = "fatal: unable to access 'user:pa=MARKER@host/repo': The requested URL returned error: 404";
        let redacted = redact_credentials_in_text(text);
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(redacted.contains("host/repo"), "{redacted}");
        // `=` before the userinfo still bounds the span after it.
        assert_eq!(
            redact_credentials_in_text("key url=user:pass@host/repo end"),
            "key url=host/repo end"
        );
        // The whole-URL sanitizer sees the same shape in a match value.
        let sanitized =
            sanitize_url_for_error("http://127.0.0.1/search?match=user%3Apa%3DMARKER%40host");
        assert!(!sanitized.contains("MARKER"), "{sanitized}");
        assert!(sanitized.contains("match=[redacted]"), "{sanitized}");
    }

    #[test]
    fn triple_slash_scheme_urls_strip_userinfo() {
        // OCR 194adee HIGH-1: after `://` the rest starts with a
        // slash, so the authority end is 0 and the strip never runs.
        assert_eq!(
            sanitize_url_for_error("https:///user:MARKER@host/repo"),
            "https:///host/repo"
        );
        assert_eq!(
            sanitize_url_for_error("https:////user:MARKER@host/repo"),
            "https:////host/repo"
        );
        // The path helper names the real path, never the credential.
        assert_eq!(url_path("https:///user:MARKER@host/repo"), "/host/repo");
        assert_eq!(url_path("https:////user:MARKER@host/repo"), "//host/repo");
        // A triple slash with no userinfo passes through unchanged.
        assert_eq!(
            sanitize_url_for_error("https:///host/repo"),
            "https:///host/repo"
        );
        // The scheme-relative branch has the same shape.
        assert_eq!(
            sanitize_url_for_error("///user:MARKER@host/repo"),
            "///host/repo"
        );
    }

    #[test]
    fn query_supplied_scheme_delimiter_does_not_hide_credentials() {
        // The nested-credential detector splits on the first `://`
        // anywhere, so a query-supplied delimiter drops the real
        // authority from the scan (plusky CR on #1255).
        assert!(url_has_nested_credential_url(
            "user:MARKER@example.org/path?next=https://other.example.org"
        ));
        assert!(url_has_nested_credential_url(
            "https:/user:MARKER@example.org/path?next=https://other.example.org"
        ));
        assert!(!url_has_nested_credential_url(
            "https:/path?next=https://other.example.org"
        ));
        // The error sanitizer already redacts these shapes — the
        // gap is the gate, not the sanitizer — so these pass
        // before the fix and pin the sanitizer's half.
        assert_eq!(
            sanitize_url_for_error("example.org/archive?token=<redacted>"),
            "example.org/archive?token=[redacted]"
        );
        assert_eq!(
            sanitize_url_for_error(
                "https:/user:MARKER@example.org/path?next=https://other.example.org"
            ),
            "https:/example.org/path?next=https://other.example.org"
        );
    }

    #[test]
    fn single_slash_scheme_url_has_userinfo() {
        // Plusky CR on #1255: `url_text_has_userinfo` returns
        // false when neither `//` at the start nor `://` is
        // present, so a malformed single-slash alias survives
        // loading and can reach merged output. The first segment
        // after the one slash is authority-like, so a credential
        // there counts — a bare username too, like the
        // `scheme://` authority.
        assert!(url_text_has_userinfo("https:/user:MARKER@example.org/path"));
        assert!(url_text_has_userinfo("https:/user@example.org/path"));
        // A `://` in the query must not stand in for the scheme:
        // the query supplies the delimiter, so the check looks at
        // the nested host instead of the original userinfo
        // (plusky CR on #1255).
        assert!(url_text_has_userinfo(
            "https:/user:MARKER@example.org/path?next=https://other.example.org"
        ));
        // No userinfo: a plain single-slash path is not one.
        assert!(!url_text_has_userinfo("https:/path/to/file"));
        // A drive-letter path is not a scheme: it passes through,
        // the same way the error sanitizer treats it.
        assert!(!url_text_has_userinfo("C:/user@host"));
        // An `@` in a later path segment is data, not userinfo.
        assert!(!url_text_has_userinfo("https://api.example.org/path@x"));
        // A nested credentialed URL in the query is data, not the
        // outer authority: the outer URL carries no userinfo.
        assert!(!url_text_has_userinfo(
            "https://example.org/path?next=https://user:MARKER@evil.example/x"
        ));
    }

    #[test]
    fn display_sanitizer_strips_triple_slash_password() {
        assert_eq!(
            sanitize_url_for_display("https:///user:MARKER@host/repo"),
            "https:///user@host/repo"
        );
    }

    #[test]
    fn nested_credentialed_url_in_path_redacts() {
        // OCR 194adee HIGH-2: a credentialed URL nested in the
        // path survives — the authority strip covers only the first
        // authority and the nested scan covers only query values.
        assert_eq!(
            sanitize_url_for_error("https://api.example.org/r/https://user:MARKER@evil.example/x"),
            "https://api.example.org/r/https://evil.example/x"
        );
        // An encoded nested URL in a path segment redacts wholesale,
        // the same way encoded credential query values do.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.example.org/r/https%3A%2F%2Fuser%3AMARKER%40evil.example%2Fx"
            ),
            "https://api.example.org/r/[redacted]"
        );
        // A bare credentialed segment redacts the same way.
        assert_eq!(
            sanitize_url_for_error("https://api.example.org/r/user:MARKER@evil.example/x"),
            "https://api.example.org/r/[redacted]/x"
        );
        // A nested URL without credentials passes through unchanged.
        assert_eq!(
            sanitize_url_for_error("https://api.example.org/r/https://example.org/x"),
            "https://api.example.org/r/https://example.org/x"
        );
        // A nested URL in the fragment redacts the same way.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.example.org/r/x#https://user:MARKER@evil.example/y"
            ),
            "https://api.example.org/r/x#https://evil.example/y"
        );
        // The query still redacts by value, not by nested scan.
        assert_eq!(
            sanitize_url_for_error(
                "https://api.example.org/r/https://user:MARKER@evil.example/x?token=MARKER"
            ),
            "https://api.example.org/r/https://evil.example/x?token=[redacted]"
        );
    }

    #[test]
    fn free_text_nested_and_triple_slash_urls_redact() {
        // The free-text sanitizer inherits the same fixes: a nested
        // credentialed URL in the path and a triple-slash scheme URL.
        let redacted = redact_credentials_in_text(
            "redirect https://api.example.org/r/https://user:MARKER@evil.example/x end",
        );
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(
            redacted.contains("https://api.example.org/r/https://evil.example/x"),
            "{redacted}"
        );
        let redacted = redact_credentials_in_text("see https:///user:MARKER@host/repo here");
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(redacted.contains("https:///host/repo"), "{redacted}");
    }

    #[test]
    fn fragment_credentialed_urls_redact() {
        // OCR 5bea5a7 F1: the fragment got only the raw `://` span
        // scan; the path's per-segment bare/encoded treatment was
        // missing, so every other fragment form survived.
        // Bare credentialed fragment.
        assert_eq!(
            sanitize_url_for_error("https://host/p#user:MARKER@evil/x"),
            "https://host/p#[redacted]/x"
        );
        // Percent-encoded `://` nested URL in the fragment.
        assert_eq!(
            sanitize_url_for_error("https://host/p#https%3A%2F%2Fuser%3AMARKER%40evil%2Fx"),
            "https://host/p#[redacted]"
        );
        // Percent-encoded bare credential in the fragment.
        assert_eq!(
            sanitize_url_for_error("https://host/p#user%3AMARKER%40evil%2Fx"),
            "https://host/p#[redacted]"
        );
        // Single-slash nested URL: the credentialed segment redacts.
        assert_eq!(
            sanitize_url_for_error("https://host/p#https:/user:MARKER@evil/x"),
            "https://host/p#https:/[redacted]/x"
        );
        // Scheme-relative nested URL in the fragment.
        assert_eq!(
            sanitize_url_for_error("https://host/p#//user:MARKER@evil/x"),
            "https://host/p#//[redacted]/x"
        );
        // A plain fragment without credentials passes through.
        assert_eq!(
            sanitize_url_for_error("https://host/p#section-1"),
            "https://host/p#section-1"
        );
        // A fragment `token=...` value redacts like a query value.
        assert_eq!(
            sanitize_url_for_error("https://host/p#token=MARKER"),
            "https://host/p#token=[redacted]"
        );
        // The path helper inherits the fragment fix.
        assert_eq!(
            url_path("https://host/p#user:MARKER@evil/x"),
            "/p#[redacted]/x"
        );
        assert_eq!(
            url_path("https://host/p#https%3A%2F%2Fuser%3AMARKER%40evil%2Fx"),
            "/p#[redacted]"
        );
    }

    #[test]
    fn bracketed_passwords_redact_in_both_sanitizer_paths() {
        // OCR 5bea5a7 F2: brackets are valid userinfo characters
        // (RFC 3986 sub-delims), so a password holding `(`, `)`,
        // `[`, `]`, `{` or `}` must redact — they bound the span
        // start, not the token.
        for prefix in [
            "user%3Apa%28MARKER%40host",
            "user%3Apa%29MARKER%40host",
            "user%3Apa%5BMARKER%40host",
            "user%3Apa%5DMARKER%40host",
            "user%3Apa%7BMARKER%40host",
            "user%3Apa%7DMARKER%40host",
        ] {
            let url = format!("http://127.0.0.1/search?match={prefix}");
            let sanitized = sanitize_url_for_error(&url);
            assert!(!sanitized.contains("MARKER"), "{sanitized}");
            assert!(sanitized.contains("match=[redacted]"), "{sanitized}");
        }
        // Free text: the credential redacts and the opening bracket
        // that bounds the span is kept.
        let redacted = redact_credentials_in_text(
            "fatal: unable to access 'user:pa(MARKER@host/repo': The requested URL returned error: 404",
        );
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(redacted.contains("host/repo"), "{redacted}");
        assert_eq!(
            redact_credentials_in_text("see (user:pass@host/repo) here"),
            "see (host/repo) here"
        );
        assert_eq!(redact_credentials_in_text("f(x:y@z)"), "f(z)");
        // `/`, `?`, `#` in a password survive: a deliberate skip —
        // they terminate the authority, so the string is not a
        // credentialed URL at all (the same class as the schemeless
        // `/` low). Pinned so the boundary is explicit.
        for prefix in [
            "user%3Apa%2FMARKER%40host",
            "user%3Apa%3FMARKER%40host",
            "user%3Apa%23MARKER%40host",
        ] {
            let url = format!("http://127.0.0.1/search?match={prefix}");
            let sanitized = sanitize_url_for_error(&url);
            assert!(
                sanitized.contains("MARKER"),
                "skip pin: {sanitized} should still carry the marker"
            );
        }
    }

    #[test]
    fn display_sanitizer_strips_nested_and_single_slash_passwords() {
        // OCR 5bea5a7 F3: display never handled nested credentialed
        // URLs or the malformed single-slash form.
        assert_eq!(
            sanitize_url_for_display("https:/user:MARKER@host/repo"),
            "https:/user@host/repo"
        );
        assert_eq!(
            sanitize_url_for_display("https:/user@host/repo"),
            "https:/user@host/repo"
        );
        assert_eq!(sanitize_url_for_display("C:/user@host"), "C:/user@host");
        // A nested credentialed URL in the path: password stripped,
        // username kept (the display contract).
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/https://user:MARKER@evil.example/x"
            ),
            "https://api.example.org/r/https://user@evil.example/x"
        );
        assert_eq!(
            sanitize_url_for_display("https://api.example.org/r/user:MARKER@evil.example/x"),
            "https://api.example.org/r/user@evil.example/x"
        );
        // The fragment gets the same treatment (the F1 lesson: the
        // fragment is not a second-class region).
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/x#https://user:MARKER@evil.example/y"
            ),
            "https://api.example.org/r/x#https://user@evil.example/y"
        );
        assert_eq!(
            sanitize_url_for_display("https://api.example.org/r/x#user:MARKER@evil.example/y"),
            "https://api.example.org/r/x#user@evil.example/y"
        );
        // Scheme-relative and scp-like forms strip the password too.
        assert_eq!(
            sanitize_url_for_display("//user:MARKER@host/repo"),
            "//user@host/repo"
        );
        assert_eq!(
            sanitize_url_for_display("///user:MARKER@host/repo"),
            "///user@host/repo"
        );
        assert_eq!(
            sanitize_url_for_display("user:MARKER@host/repo"),
            "user@host/repo"
        );
        // Audit sibling: the schemeless backslash spelling strips
        // the password the same way, through the scp-like strip.
        assert_eq!(
            sanitize_url_for_display("example.org\\user:MARKER@evil/path"),
            "example.org\\user@evil/path"
        );
        assert_eq!(
            sanitize_url_for_display("user:MARKER@host:path"),
            "user@host:path"
        );
        assert_eq!(
            sanitize_url_for_display("//user@host/repo"),
            "//user@host/repo"
        );
        // A backslash ends the authority for a scheme-relative URL
        // the same way a slash does: only the password strips, the
        // username stays — with and without a later path. A
        // credential-free backslash path normalizes to a slash.
        assert_eq!(
            sanitize_url_for_display("//example.org\\user:MARKER@evil/path"),
            "//example.org/user@evil/path"
        );
        assert_eq!(
            sanitize_url_for_display("//example.org\\user:MARKER@evil"),
            "//example.org/user@evil"
        );
        assert_eq!(
            sanitize_url_for_display("//example.org\\path"),
            "//example.org/path"
        );
        assert_eq!(
            sanitize_url_for_display("git@github.com:owner/repo.git"),
            "git@github.com:owner/repo.git"
        );
        // The scp form still passes through unchanged, and a
        // credential query value still redacts.
        assert_eq!(sanitize_url_for_display("user@host:path"), "user@host:path");
        assert_eq!(
            sanitize_url_for_display("https://host/p?token=MARKER"),
            "https://host/p?token=[redacted]"
        );
    }

    #[test]
    fn plusky_cr5_cr6_nested_scheme_and_equals_colon_redact() {
        // plusky CR5/CR6 + mimi1vx 6382621157: three cases that
        // still retained credential text on head 76614ff, each
        // verified to leak by probe before the fix.
        // (1) Free text: the last colon in
        // `user:MARKER=foo:bar@host` sits after the `=`, so the
        // scan treated part of the password as a field prefix and
        // left `user:MARKER=host` behind. The whole ambiguous
        // candidate redacts; a `=` before the first colon still
        // bounds the span after it.
        let redacted = redact_credentials_in_text(
            "fatal: unable to access 'user:MARKER=foo:bar@host/repo': The requested URL returned error: 403",
        );
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(redacted.contains("host/repo"), "{redacted}");
        assert_eq!(
            redact_credentials_in_text("key url=user:MARKER=foo:bar@host/repo end"),
            "key url=host/repo end"
        );
        // (2) Schemeless URL with a nested scheme in the path:
        // the nested `://` was treated as the outer scheme, so
        // the nested authority was copied into the untouched head.
        assert_eq!(
            sanitize_url_for_error("host/path/https://user:MARKER@evil/x"),
            "host/path/https://evil/x"
        );
        assert_eq!(
            sanitize_url_for_display("host/path/https://user:MARKER@evil/x"),
            "host/path/https://user@evil/x"
        );
        // (3) Display: a nested scheme in the query won over the
        // outer schemeless authority, so the outer password was
        // never stripped. The username stays (display contract).
        assert_eq!(
            sanitize_url_for_display("user:MARKER@host/path?next=https://example.org"),
            "user@host/path?next=https://example.org"
        );
    }

    #[test]
    fn display_sanitizer_strips_password_from_encoded_nested_segments() {
        // GO verdict L1 on #1255 (head 76614ff): the display
        // sanitizer passed percent-encoded nested credentialed URLs
        // in the path/fragment through unchanged — the password is
        // trivially recoverable from the encoded form. The segment
        // is decoded, stripped the display way (username kept),
        // and re-encoded as one segment, so it still decodes to
        // the same nested URL minus the password.
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/https%3A%2F%2Fuser%3As3cret-pw%40evil.example%2Fx"
            ),
            "https://api.example.org/r/https:%2F%2Fuser%40evil.example%2Fx"
        );
        // The fragment gets the same treatment.
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/x#https%3A%2F%2Fuser%3As3cret-pw%40evil.example%2Fy"
            ),
            "https://api.example.org/r/x#https:%2F%2Fuser%40evil.example%2Fy"
        );
        // Scheme-relative and schemeless forms strip the same way.
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/%2F%2Fuser%3As3cret-pw%40evil.example%2Fx"
            ),
            "https://api.example.org/r/%2F%2Fuser%40evil.example%2Fx"
        );
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/user%3As3cret-pw%40evil.example%2Fx"
            ),
            "https://api.example.org/r/user%40evil.example%2Fx"
        );
        // A password holding encoded characters is gone too, and a
        // credential query value inside the nested URL redacts.
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/https%3A%2F%2Fuser%3As3%2540cret%40evil.example%2Fx"
            ),
            "https://api.example.org/r/https:%2F%2Fuser%40evil.example%2Fx"
        );
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/https%3A%2F%2Fuser%3As3cret-pw%40evil.example%2Fx%3Ftoken%3Dabc"
            ),
            "https://api.example.org/r/https:%2F%2Fuser%40evil.example%2Fx%3Ftoken%3D%5Bredacted%5D"
        );
        // A doubly encoded segment is reduced layer by layer: the
        // result still decodes (twice) to the nested URL minus the
        // password, and no layer retains it.
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/https%253A%252F%252Fuser%253As3cret-pw%2540evil.example%252Fx"
            ),
            "https://api.example.org/r/https:%252F%252Fuser%2540evil.example%252Fx"
        );
        // A doubly encoded credentialed URL as a query value
        // redacts too (the query check peels layers the same way).
        assert_eq!(
            sanitize_url_for_display(
                "https://host/p?next=https%253A%252F%252Fuser%253As3cret-pw%2540evil.example%252Fx"
            ),
            "https://host/p?next=[redacted]"
        );
        // A userinfo whose colon is percent-encoded is a username,
        // not a credential: RFC 3986 section 3.2.1 splits userinfo
        // on the raw `:`, so `user%3As3cret-pw` decodes to the
        // username `user:s3cret-pw` with no password — and no
        // in-tree consumer splits a decoded userinfo. The display
        // contract keeps usernames, so it passes through unchanged.
        assert_eq!(
            sanitize_url_for_display("https://user%3As3cret-pw@host/repo"),
            "https://user%3As3cret-pw@host/repo"
        );
        // An encoded nested URL without credentials still passes
        // through unchanged.
        assert_eq!(
            sanitize_url_for_display(
                "https://api.example.org/r/https%3A%2F%2Fgithub.com%2FopenSUSE%2Fx"
            ),
            "https://api.example.org/r/https%3A%2F%2Fgithub.com%2FopenSUSE%2Fx"
        );
    }
}
