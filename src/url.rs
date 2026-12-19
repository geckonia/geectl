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

/// The most encoding layers a credential check peels. A value still
/// carrying encoded layers past the cap is not proven benign, so
/// every peeling check fails closed there — the value redacts, the
/// name counts as credential-bearing, the authority strips whole —
/// instead of peeling to a fixed point, which costs a full scan per
/// layer on a nested encoding (`%252525...`) a server can craft in
/// a few kilobytes.
pub(crate) const MAX_ENCODED_LAYERS: usize = 8;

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
    // An entity reference spelling structure outside pair
    // separators (`&#35;`, `&#64;`, an unknown reference) has
    // no proven-safe span redaction: fail closed whole.
    if entity_spelling_is_unjudged(url, true) {
        return "[redacted]".to_string();
    }
    // A `://` only delimits a scheme when it appears before any
    // `/`, `?`, or `#`: a `://` inside the path or query belongs
    // to a nested URL, and treating it as the scheme leaves the
    // outer authority's credentials in place
    // (`//user:MARKER@host/path?next=https://example.org`).
    let Some(scheme_end) = url
        .find("://")
        .filter(|&pos| !url[..pos].contains(['/', '?', '#']))
    else {
        // A scheme-relative URL (`//user:pass@host/path`) carries
        // its authority after the `//`: strip userinfo there, then
        // redact credential query values the same way as below.
        if let Some(rest) = url.strip_prefix("//") {
            // The authority starts after the separator run:
            // extra slashes, WHATWG-ignored tab/CR/LF, and (for
            // a special scheme) backslashes — a tab between the
            // slashes (`https://\t/user@host`) must not stop the
            // scan at the tab and miss the credentials after it.
            let slash_run = scheme_slash_run(rest, true).1;
            let after_slashes = &rest[slash_run..];
            // As in the `://` branch: a backslash ends the
            // authority here too (the branch reads the run as a
            // special scheme's), and the path's backslashes read
            // as slashes.
            let authority_end = after_slashes
                .find(['/', '?', '#', '\\'])
                .unwrap_or(after_slashes.len());
            // As in the `://` branch: the tail normalizes even
            // when nothing strips, so a credential after the
            // backslash (`//example.org\user:pass@evil/path`)
            // reaches the nested scan as a path segment and
            // redacts there, instead of passing through raw
            // with the credential in place.
            let tail = normalize_backslash_path(&after_slashes[authority_end..]);
            let stripped = match strip_userinfo_from_authority(&after_slashes[..authority_end]) {
                Some(host) => format!("//{}{}{}", &rest[..slash_run], host, tail),
                None => format!(
                    "//{}{}{}",
                    &rest[..slash_run],
                    &after_slashes[..authority_end],
                    tail
                ),
            };
            return redact_credential_query_values(&sanitize_nested_path_urls(&stripped));
        }
        // An scp-like URL (`user@host:path`) carries no scheme, so
        // the authority strip below never runs: strip its user the
        // same way, or the two SSH forms render inconsistently in
        // error context (one keeps `user@`, the other loses it).
        // A string with no `@` before its first `:` is not scp-like
        // and passes through unchanged. Either way, a credential
        // query value still redacts: `host/path?token=...` has no
        // authority to strip, but its query can still carry one.
        // A malformed single-slash URL (`https:/user:pass@host/repo`)
        // carries its authority after the one slash: strip userinfo
        // there. The scp-like strip below cannot see it — its head,
        // `https:`, holds no `@`.
        let stripped = strip_single_slash_scheme_user(url);
        return redact_credential_query_values(&sanitize_nested_path_urls(&strip_scp_like_user(
            &stripped,
        )));
    };
    let after_scheme = scheme_end + 3;
    let rest = &url[after_scheme..];
    // The authority ends at the first `/`, `?`, or `#`. Userinfo only
    // exists inside the authority; an `@` in the path, query, or
    // fragment is data, not a credential separator, and must be left
    // alone (stripping at it would misname the resource).
    //
    // The authority starts after the separator run: extra
    // slashes, WHATWG-ignored tab/CR/LF, and (for a special
    // scheme) backslashes — a tab between the slashes
    // (`https://\t/user@host`) must not stop the scan at the tab
    // and miss the credentials after it.
    let special = is_special_scheme(&url[..scheme_end]);
    let slash_run = scheme_slash_run(rest, special).1;
    let after_slashes = &rest[slash_run..];
    // For a special scheme a backslash ends the authority, as a
    // slash does: `example.org\path` names host `example.org`
    // with path `/path`, not a host named `example.org\path` —
    // without this the strip below reads the path as the authority
    // and rewrites the host. For any other scheme a backslash is
    // path data.
    let terminators: &[char] = if special {
        &['/', '?', '#', '\\']
    } else {
        &['/', '?', '#']
    };
    let authority_end = after_slashes
        .find(terminators)
        .unwrap_or(after_slashes.len());
    let tail = &after_slashes[authority_end..];
    let tail = if special {
        normalize_backslash_path(tail)
    } else {
        tail.to_string()
    };
    // Userinfo ends at the LAST `@` in the authority (RFC 3986): a
    // password may itself contain `@` (e.g. user:p@ss@host), so
    // stripping at the first `@` would leave part of the password in
    // the sanitized URL. The separator may itself be percent-encoded
    // (`%40`, `%2540`): the strip is decode-aware, so an encoded
    // userinfo strips the same way a literal one does.
    let stripped = match strip_userinfo_from_authority(&after_slashes[..authority_end]) {
        Some(host) => {
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..after_scheme]);
            out.push_str(&rest[..slash_run]);
            out.push_str(host);
            out.push_str(&tail);
            out
        }
        None => {
            // The same rebuild without a strip: the tail still
            // normalizes, so a credential-free backslash path
            // (`https://example.org\path`) does not pass through
            // with the separator unnormalized.
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..after_scheme]);
            out.push_str(&rest[..slash_run]);
            out.push_str(&after_slashes[..authority_end]);
            out.push_str(&tail);
            out
        }
    };
    redact_credential_query_values(&sanitize_nested_path_urls(&stripped))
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
/// Windows drive path, not a URL. The nested scans use it to tell
/// a local path's segments from a URL's: a `user:pass@host`
/// segment in a drive path is filesystem data, never a nested
/// credential — while a nested `://` URL inside the path still
/// sanitizes, since the drive path cannot hide one.
fn has_one_letter_scheme(url: &str) -> bool {
    url.find(':')
        .is_some_and(|colon| url[..colon].chars().count() == 1)
}

/// Normalize WHATWG path separators in `tail` — the part of a URL
/// after its authority: for a special scheme a backslash is a
/// slash, so `example.org\path` names `/path`. Only the path
/// (before `?` or `#`) normalizes; a backslash in the query or
/// fragment is data and stays.
fn normalize_backslash_path(tail: &str) -> String {
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    if !tail[..path_end].contains('\\') {
        return tail.to_string();
    }
    let mut out = String::with_capacity(tail.len());
    out.push_str(&tail[..path_end].replace('\\', "/"));
    out.push_str(&tail[path_end..]);
    out
}

/// The separator run after a scheme's `:` in a single-slash (or
/// no-slash, or backslash) spelling: `(slashes, consumed)` — how
/// many real slashes (`/`, and `\\` for a special scheme) the run
/// holds, and how many bytes it spans. WHATWG-ignored tab/CR/LF
/// inside the run do not hide the separator, and a run of ignored
/// characters alone is no separator at all.
fn scheme_slash_run(rest: &str, special: bool) -> (usize, usize) {
    let mut slashes = 0;
    let mut consumed = 0;
    for (i, c) in rest.char_indices() {
        match c {
            '/' => slashes += 1,
            '\\' if special => slashes += 1,
            '\t' | '\n' | '\r' => {}
            _ => break,
        }
        consumed = i + 1;
    }
    (slashes, consumed)
}

/// True when a URL carries credentials — userinfo, a credential-named
/// query value, or a nested credentialed URL. A bare username counts:
/// a meta or scmsync URL never needs userinfo at all, and a password
/// may hide behind a percent-encoded colon (`user%3Apass@host`) the
/// literal-`:` check would miss — the authority strip keys on `@`,
/// not `:`, so it is caught here too. Validation is separate from
/// display masking: an entity reference spelling punctuation makes
/// the sanitizer suppress the whole URL, but that alone is not a
/// credential (`/docs/O&apos;Brien` is a benign path), so the
/// decoded reading is judged instead — an entity-spelled userinfo
/// or credential pair still counts, and an unknown reference fails
/// closed.
pub fn url_has_credentials(url: &str) -> bool {
    if entity_spelling_is_unjudged(url, true) {
        let decoded = decode_name_spelling(url);
        return decoded.contains(UNRESOLVABLE_NAME) || sanitize_url_for_error(&decoded) != decoded;
    }
    sanitize_url_for_error(url) != url
}

/// The part of `text` after a LEADING `scheme://` delimiter: the
/// `://` counts only when it comes before any `/`, `?`, or `#`, so
/// it is the scheme delimiter and not one a query or fragment
/// supplied (`https:/user:pass@host/path?next=https://other` has
/// no leading scheme — the `://` belongs to the nested URL). The
/// same discipline `sanitize_url_for_error` already uses. Every
/// check that splits on `://` to find the authority must use this:
/// splitting on the first `://` anywhere reads the nested host
/// instead of the original authority, and a credential in the
/// original authority goes unseen.
pub(crate) fn after_leading_scheme(text: &str) -> Option<&str> {
    text.find("://")
        .filter(|&pos| !text[..pos].contains(['/', '?', '#']))
        .map(|pos| &text[pos + 3..])
}

/// True when a spec Source: value (or a basename derived from one)
/// looks like a URL that may carry credentials — as opposed to a
/// plain file name: a scheme (`://`), a scheme-relative `//`
/// authority, or a bare `user:pass@` span. A file name carrying an
/// `@` (`foo@bar-2.0.tar.gz`) has no colon before the `@` and is
/// not one; neither is a bare `user@host` without a password — the
/// value is ambiguous with a relative path, so it renders verbatim.
/// A credential-named query or fragment pair (`?token=...`,
/// `#token=...`) counts too, and so does a credential smuggled as
/// a nested URL in a query value — the sanitizer redacts both, so
/// the gate must open for them (plusky CR on #1255).
pub(crate) fn value_may_carry_credentials(value: &str) -> bool {
    value.contains("://")
        || value.starts_with("//")
        || find_bare_userinfo_span(value).is_some()
        || url_has_credential_pair(value)
        || url_has_nested_credential_url(value)
}

/// The authority of a URL with userinfo stripped (`user:pass@host:port`
/// becomes `host:port`): the host a `url_host` result carries for error
/// context. Userinfo ends at the LAST `@` (RFC 3986), as in
/// `sanitize_url_for_error`, so a password containing `@` is fully stripped.
/// The separator may itself be percent-encoded (`%40`, `%2540`): the strip
/// is decode-aware, so an encoded userinfo strips the same way a literal
/// one does. A bare host or host:port has no `@` and passes through unchanged.
pub fn sanitize_authority_for_error(authority: &str) -> &str {
    // No pair structure exists in an authority, so any
    // entity-spelled punctuation is unjudged structure.
    if entity_spelling_is_unjudged(authority, false) {
        return "[redacted]";
    }
    strip_userinfo_from_authority(authority).unwrap_or(authority)
}

/// The user of a schemeless URL, stripped; anything else passes
/// through unchanged. Userinfo ends at the last `@` before the
/// first `/`, `?`, or `#`, so both the `user@host:path` form and the
/// password-carrying `user:pass@host/path` form strip, while a
/// string with no `@` before its first `/` — a local path, a
/// `host:port` — passes through unchanged. The authority ends at
/// `?` and `#` too: an `@` in the query or fragment is data, not a
/// credential separator — searching past the query boundary strips
/// the `?token=` name and leaves the secret behind
/// (`host?token=alice@MARKER` became `MARKER`).
/// Whether `head` (up to the first `/`, `?`, or `#`) spells an
/// opaque `scheme:address` value rather than a credentialed
/// authority: a literal scheme separator in the raw text, a
/// RECOGNIZED opaque scheme, and nothing after the host (`/`,
/// `?`, `#`, or a `:port`). The scheme must be a known opaque
/// one (`mailto`, `tel`, `data`, `urn`) — a bare word is not a
/// scheme: `user:MARKER@example.com` is a credentialed
/// authority (the local name of a pathless `git://` URL) and
/// strips, while `mailto:user@example.com` is an address and
/// does not. `decoded` is the head fully decoded and `at` the
/// last `@` in it; `tail_follows` says whether the raw string
/// continues past the head — the follows check runs in both
/// spaces, so an encoded separator after the host counts the
/// same way a literal one does. The scheme separator itself must
/// be literal: an encoded `:`/`@` is data until decoded, and the
/// decode-aware strips below handle it — so an encoded credential
/// (`user%3AMARKER%40host`) never hides behind this check.
fn head_is_opaque_scheme_address(
    head: &str,
    decoded: &[u8],
    at: usize,
    tail_follows: bool,
) -> bool {
    let Some(colon) = head.find(':') else {
        return false;
    };
    let scheme = &head[..colon];
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "mailto" | "tel" | "data" | "urn"
    ) {
        return false;
    }
    // For `mailto` and `tel` the address itself can never carry a
    // password colon: a valid mailto addr-spec (RFC 6068) has no `:`
    // before the `@`, and a tel subscriber (RFC 3966) has neither
    // `:` nor `@` at all. A `:` between the scheme colon and the
    // `@` is a `user:pass@` credential wearing the scheme as a
    // prefix, so it is not an opaque address. `data` content is
    // arbitrary and a URN nss may legitimately contain `:` and
    // `@`, so those two keep the shape-only check (OCR on the
    // libraries redo). The scheme matched literally above, so its
    // colon sits at the same index in the decoded head.
    if matches!(scheme.to_ascii_lowercase().as_str(), "mailto" | "tel")
        && decoded[colon + 1..at].contains(&b':')
    {
        return false;
    }
    let dec_end = decoded
        .iter()
        .position(|&b| b == b'/' || b == b'?' || b == b'#')
        .unwrap_or(decoded.len());
    let follows = tail_follows || dec_end < decoded.len() || decoded[at + 1..].contains(&b':');
    !follows
}

fn strip_scp_like_user(url: &str) -> String {
    let head_end = url.find(['/', '?', '#']).unwrap_or(url.len());
    let head = &url[..head_end];
    // The `@` must belong to the head's userinfo, not to an opaque
    // `scheme:address` spelling: `mailto:user@example.com` is an
    // opaque address, not a remote — unless a `/`, `?`, `#`, or `:`
    // follows the host, which marks a `user:pass@host/path` (or
    // `host:path`) form the bare-user rule cannot see. A bare
    // word (`user:MARKER@example.com`, `x:y@z` in free text) is
    // not a scheme, so it still strips. The opaque check keys on
    // a literal separator under a recognized opaque scheme (see
    // `head_is_opaque_scheme_address`); the strip itself stays
    // decode-aware, so an encoded separator (`%40`) strips the
    // same way a literal one does.
    let (decoded, _, over_cap) = fully_decode_with_spans(head);
    if over_cap {
        // Still encoded past the layer cap: the head is not proven
        // free of userinfo, so it redacts whole.
        return format!("[redacted]{}", &url[head_end..]);
    }
    let Some(at) = decoded.iter().rposition(|&byte| byte == b'@') else {
        return url.to_string();
    };
    let first_colon = decoded.iter().position(|&byte| byte == b':');
    let bare_user = first_colon.is_none_or(|colon| at < colon);
    if !bare_user && head_is_opaque_scheme_address(head, &decoded, at, head_end < url.len()) {
        return url.to_string();
    }
    match strip_userinfo_from_authority(head) {
        Some(host) => format!("{host}{}", &url[head_end..]),
        None => url.to_string(),
    }
}

/// Strip userinfo from a URL spelled with a single slash
/// (`https:/user:pass@host/repo`), with no slash
/// (`https:user:pass@host/repo`), or with backslashes
/// (`https:\\user:pass@host/repo`) for a special scheme: the `://`
/// branch in `sanitize_url_for_error` never sees the spelling, and
/// the scp-like strip — which looks before the first `/` — cannot
/// see it. The prefix before the slashes must look like a scheme
/// of at least two characters, so a drive-letter path
/// (`C:/user@host`) passes through unchanged. WHATWG-ignored
/// tab/CR/LF inside the separator run do not hide it
/// (`https:\t/user@host` strips), and a backslash counts for a
/// special scheme. A special scheme reads the segment as an
/// authority, so any userinfo in it strips; any other scheme
/// reads it as a path, so only a `user:pass@` spelling — a colon
/// before the userinfo separator — strips, and a bare `user@`
/// stays (it is path data, as in `ssh:/user@host/...`). The
/// segment ends at the first `/`, `?`, or `#`, and the strip is
/// decode-aware, so an encoded separator (`%40`) strips the same
/// way a literal `@` does.
fn strip_single_slash_scheme_user(url: &str) -> String {
    let Some(colon) = url.find(':') else {
        return url.to_string();
    };
    let scheme = &url[..colon];
    if scheme.len() < 2
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return url.to_string();
    }
    let rest = &url[colon + 1..];
    let special = is_special_scheme(scheme);
    let (slashes, consumed) = scheme_slash_run(rest, special);
    if slashes == 0 && !special {
        return url.to_string();
    }
    let after_slashes = &rest[consumed..];
    // As in the `://` branch: for a special scheme a backslash
    // ends the authority; for any other scheme it is path data.
    let terminators: &[char] = if special {
        &['/', '?', '#', '\\']
    } else {
        &['/', '?', '#']
    };
    let authority_end = after_slashes
        .find(terminators)
        .unwrap_or(after_slashes.len());
    let segment = &after_slashes[..authority_end];
    if !special {
        // A non-special scheme reads the segment as a path: only
        // a `user:pass@` spelling strips. The check runs in
        // decoded space, so an encoded separator (`%40`) or an
        // encoded colon (`%3A`) counts the same way a literal
        // one does.
        let (decoded, _, over_cap) = fully_decode_with_spans(segment);
        if !over_cap {
            let Some(at) = decoded.iter().rposition(|&byte| byte == b'@') else {
                return url.to_string();
            };
            if !decoded[..at].contains(&b':') {
                return url.to_string();
            }
        }
        // Past the layer cap the segment is not proven free of a
        // `user:pass@` spelling: fall through to the strip, which
        // empties an over-cap authority.
    }
    match strip_userinfo_from_authority(segment) {
        Some(host) => {
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..colon + 1 + consumed]);
            out.push_str(host);
            out.push_str(&after_slashes[authority_end..]);
            out
        }
        None => {
            // As in the `://` branch: for a special scheme the
            // tail normalizes even when nothing strips, so a
            // credential after the backslash
            // (`https:/example.org\user:pass@evil/path`) reaches
            // the nested scan as a path segment with the host
            // intact, instead of redacting the host along with
            // it. For any other scheme a backslash is path data
            // and stays. The strip arm above keeps the raw tail:
            // a backslash separator run (`https:\\host\path`)
            // stays spelled that way, and normalizing only the
            // path would mix the spellings.
            let tail = if special {
                normalize_backslash_path(&after_slashes[authority_end..])
            } else {
                after_slashes[authority_end..].to_string()
            };
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..colon + 1 + consumed]);
            out.push_str(segment);
            out.push_str(&tail);
            out
        }
    }
}

/// Strip only the password from a URL for display (clone URLs in
/// `repo-show` output and branch results): `user:pass@host` becomes
/// `user@host`, and a bare username (`git@host`) is kept — an SSH user
/// name is not a credential, and dropping it makes an `ssh://` clone
/// URL unusable (a clone from it authenticates as the local OS user).
/// Credential-named query values are redacted the same way as for
/// error context. Nested credentialed URLs in the path or fragment
/// have their passwords stripped the same way, and a malformed
/// single-slash URL (`https:/user:pass@host`) strips its password
/// too. This is the display contract, separate from
/// `sanitize_url_for_error`, which strips the whole userinfo: display
/// paths use this helper, error paths use that one, so the two cannot
/// drift into each other.
pub fn sanitize_url_for_display(url: &str) -> String {
    // As in `sanitize_url_for_error`: entity-spelled
    // structure outside pair separators fails closed whole.
    if entity_spelling_is_unjudged(url, true) {
        return "[redacted]".to_string();
    }
    // A `://` only delimits the outer scheme when it appears
    // before any `/`, `?`, or `#` — the same boundary check
    // `sanitize_url_for_error` applies: a nested `://` in the
    // query (`user:pass@host/path?next=https://example.org`) is
    // not the outer scheme, and treating it as one leaves the
    // outer authority's password in place.
    let Some(scheme_end) = url
        .find("://")
        .filter(|&pos| !url[..pos].contains(['/', '?', '#']))
    else {
        // No `://`: strip the password from the outer authority in
        // whichever malformed/schemeless form it takes — single-slash
        // (`https:/user:pass@host`), scheme-relative
        // (`//user:pass@host`), or scp-like (`user:pass@host/path`).
        // Each arm is a no-op when its shape does not apply, and a
        // bare username (`user@host:path`) passes through unchanged.
        // Either way, nested credentialed URLs in the path or fragment
        // have their passwords stripped too.
        // When the single-slash arm strips, it owns the `scheme:`
        // form: the result already carries its username
        // (`ssh:user:pass@host` -> `ssh:user@host`), and the
        // scp-like arm must not re-read that scheme as a username
        // and drop it. Only a string the single-slash arm left
        // untouched reaches the scp-like arm, so a bare
        // `git:MARKER@host` still strips there instead (plusky CR
        // on #1264).
        let stripped = strip_single_slash_scheme_password(url);
        let single_slash_stripped = stripped != url;
        let stripped = strip_scheme_relative_password(&stripped);
        let stripped = if single_slash_stripped {
            stripped
        } else {
            strip_scp_like_password(&stripped)
        };
        return redact_credential_query_values(&sanitize_display_nested_urls(&stripped));
    };
    let after_scheme = scheme_end + 3;
    let rest = &url[after_scheme..];
    // The authority ends at the first `/`, `?`, or `#`, as in
    // `sanitize_url_for_error`; userinfo ends at the LAST `@` in the
    // authority (RFC 3986), so a password containing `@` is fully
    // stripped. Only the part after the first `:` in the userinfo is
    // the password — a bare username has no `:` and is kept.
    // The authority starts after the separator run, as in
    // `sanitize_url_for_error`: extra slashes,
    // WHATWG-ignored tab/CR/LF, and (for a special scheme)
    // backslashes — a tab between the slashes must not stop
    // the scan at the tab and miss the password after it.
    let special = is_special_scheme(&url[..scheme_end]);
    let slash_run = scheme_slash_run(rest, special).1;
    let after_slashes = &rest[slash_run..];
    // As in `sanitize_url_for_error`: for a special scheme a
    // backslash ends the authority and the path's backslashes read
    // as slashes.
    let terminators: &[char] = if special {
        &['/', '?', '#', '\\']
    } else {
        &['/', '?', '#']
    };
    let authority_end = after_slashes
        .find(terminators)
        .unwrap_or(after_slashes.len());
    let tail = &after_slashes[authority_end..];
    let tail = if special {
        normalize_backslash_path(tail)
    } else {
        tail.to_string()
    };
    // The password strip is decode-aware: an encoded separator
    // (`%40`) or an encoded colon (`%3A`) splits the same way a
    // literal one does, so the password cannot survive into display
    // output in an encoded spelling. A degenerate userinfo
    // (`:pass@host`) has no username to keep, so the whole userinfo
    // drops rather than leaving a dangling `@`, and an empty one
    // (`@host`) drops the same way — as the literal split did.
    let stripped = match strip_password_from_authority(&after_slashes[..authority_end]) {
        Some(authority) => {
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..after_scheme]);
            out.push_str(&rest[..slash_run]);
            out.push_str(&authority);
            out.push_str(&tail);
            out
        }
        None => {
            // As in `sanitize_url_for_error`: the tail still
            // normalizes when no password strips.
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..after_scheme]);
            out.push_str(&rest[..slash_run]);
            out.push_str(&after_slashes[..authority_end]);
            out.push_str(&tail);
            out
        }
    };
    redact_credential_query_values(&sanitize_display_nested_urls(&stripped))
}

/// Strip userinfo from every URL-shaped span in free text (git stderr,
/// a log line): a `scheme://user:pass@host/...` in a failure line would
/// otherwise carry the credential into the error message. Each span is
/// sanitized the same way `sanitize_url_for_error` sanitizes a whole
/// URL — userinfo stripped, credential query values redacted — so the
/// rule cannot drift from the whole-URL one. Text with no URL shape
/// passes through unchanged, including a bare `@` outside a URL —
/// but a bare schemeless span (`user:pass@host/...`) is a URL shape:
/// the `:` before the `@` marks the password, whatever characters
/// it holds.
pub fn redact_credentials_in_text(text: &str) -> String {
    // A whitespace-delimited token holding entity-spelled
    // structure outside pair separators (`user&#58;pass@host`,
    // `https://h/?x=1&#35;token=value`) has no proven-safe
    // span redaction: the token redacts whole, the rest of
    // the line stands.
    let text = if entity_spelling_is_unjudged(text, true) {
        let mut cleaned = String::with_capacity(text.len());
        let mut rest = text;
        while !rest.is_empty() {
            let token_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let (token, tail) = rest.split_at(token_end);
            if entity_spelling_is_unjudged(token, true) {
                cleaned.push_str("[redacted]");
            } else {
                cleaned.push_str(token);
            }
            let space_end = tail
                .find(|c: char| !c.is_whitespace())
                .unwrap_or(tail.len());
            cleaned.push_str(&tail[..space_end]);
            rest = &tail[space_end..];
        }
        cleaned
    } else {
        text.to_string()
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    loop {
        // The next URL-shaped span: a `://` (scheme URL), a bare
        // `//` (scheme-relative URL) that is not part of a `://`,
        // or a bare schemeless `user:pass@host` span (handled just
        // below, before the anchored arms).
        // The bare `//` must be handled too: a `://` inside the
        // span's query belongs to a nested URL, and scanning for
        // `://` alone would redact only the nested one and leave
        // the outer authority's credentials in the line.
        let scheme_pos = rest.find("://");
        let relative_pos = find_bare_double_slash(rest);
        // A bare schemeless span (`user:pass@host/...`) has neither
        // anchor: it is found from its `@`, and it goes first only
        // when it starts before any `://` or `//` span, so an
        // anchored span is never shadowed by it (a tie is the same
        // span either way — both arms sanitize identically).
        if let Some((bare_start, bare_end)) = find_bare_userinfo_span(rest) {
            let first_anchor = scheme_pos
                .map(|pos| scheme_span_start(rest, pos))
                .into_iter()
                .chain(relative_pos)
                .min();
            if first_anchor.is_none_or(|anchor| bare_start < anchor) {
                out.push_str(&rest[..bare_start]);
                out.push_str(&sanitize_url_for_error(&rest[bare_start..bare_end]));
                rest = &rest[bare_end..];
                continue;
            }
        }
        let (pos, is_scheme) = match (scheme_pos, relative_pos) {
            (Some(scheme), Some(relative)) if relative < scheme => (relative, false),
            (Some(scheme), _) => (scheme, true),
            (None, Some(relative)) => (relative, false),
            (None, None) => break,
        };
        if is_scheme {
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
        } else {
            // The span runs to the first whitespace, quote, or angle
            // bracket, as above. Only an authority holding `@`, or a
            // credential-named query or fragment pair, is a credential
            // URL: anything else (a `//` comment, a bare path) copies
            // past the `//` itself, so a nested `://` later in the
            // span still gets redacted. The pair check is the same
            // userinfo-only gap as the decoded predicate (plusky CR
            // on #1255): a `//evil?token=<redacted>` carries no `@`,
            // so the old gate let the secret into the line. The
            // encoded check below closes the same gap for encoded
            // segments: the rescan can only find literal `://`/`@`,
            // which an encoded segment has none of, so a
            // percent-encoded credentialed segment survived verbatim
            // (OCR NO-GO on de988a0: P5/P5b/P6/P19).
            let url_end = rest[pos..]
                .find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '<' || c == '>')
                .map(|i| pos + i)
                .unwrap_or(rest.len());
            let span = &rest[pos..url_end];
            let authority_end = span[2..]
                .find(['/', '?', '#'])
                .map(|i| i + 2)
                .unwrap_or(span.len());
            if span[2..authority_end].contains('@')
                || url_has_credential_pair(span)
                || span_has_encoded_credential(span, authority_end)
            {
                out.push_str(&rest[..pos]);
                out.push_str(&sanitize_url_for_error(span));
                rest = &rest[url_end..];
            } else {
                out.push_str(&rest[..pos + 2]);
                rest = &rest[pos + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The first `//` in `text` that is not part of a `://`: a `//`
/// preceded by `:` belongs to a scheme URL, not to a
/// scheme-relative one.
fn find_bare_double_slash(text: &str) -> Option<usize> {
    let mut start = 0;
    while let Some(pos) = text[start..].find("//").map(|i| start + i) {
        if pos == 0 || text.as_bytes()[pos - 1] != b':' {
            return Some(pos);
        }
        start = pos + 2;
    }
    None
}

/// The start of the scheme URL whose `://` sits at `scheme_pos`:
/// the scheme is the run of scheme characters before `://`;
/// anything else bounds it (a quote, a space, the line start).
/// `rfind` returns the byte index where the bounding char
/// starts; advance by that char's length, not by one - a
/// multi-byte char (an ellipsis, an accented letter) directly
/// before the scheme would otherwise land the slice
/// mid-char and panic.
fn scheme_span_start(text: &str, scheme_pos: usize) -> usize {
    text[..scheme_pos]
        .char_indices()
        .rev()
        .find(|(_, c)| !c.is_ascii_alphanumeric() && *c != '+' && *c != '-' && *c != '.')
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0)
}

/// The first bare schemeless credential span (`user:pass@host/...`)
/// in `text`, as (start, end): the span has no `://` or `//`
/// anchoring it, so it is found from its `@` — the preceding token,
/// walked back to a delimiter (whitespace, quote, bracket, `=`,
/// `,`, `;`, `&`, `|`), must hold a `:` before the `@`, marking a
/// password. The password itself may hold any character except a
/// delimiter, so no password allowlist is consulted. A bare
/// username (`git@host`) or an email (`user@example.com`) has no
/// `:` in the token and is left alone; `None` when no such span
/// exists. The end is the first whitespace, quote, or angle
/// bracket after the span start, like the other arms.
/// The separator may itself be percent-encoded (`%40`, `%2540`):
/// the token is decoded layer by layer and the `:` check runs in
/// decoded space, so `user:pass%40host` and `user%3Apass%40host`
/// redact the same way their literal twins do. The span passed to
/// the whole-URL sanitizer strips through the decoded separator
/// there.
fn find_bare_userinfo_span(text: &str) -> Option<(usize, usize)> {
    // Separator candidates in position order: a literal `@`, or an
    // encoded one starting at a `%`. The first candidate whose
    // token holds a `:` wins, as before.
    let mut candidates: Vec<(usize, usize)> = Vec::new();
    for (at, _) in text.match_indices('@') {
        candidates.push((at, at + 1));
    }
    for (pos, _) in text.match_indices('%') {
        if let Some(end) = encoded_at_separator(text, pos) {
            candidates.push((pos, end));
        }
    }
    candidates.sort_unstable();
    for (sep_start, _) in candidates {
        // The maximal token: bounded by hard delimiters only, so a
        // soft delimiter inside the password (`user:pa=MARKER@host`)
        // cannot split the token and hide the colon. `/` bounds the
        // token too, so a `host:port` after a `/` is never mistaken
        // for a password, and a `prefix/user:pass@host` keeps its
        // prefix.
        let token_start = text[..sep_start]
            .char_indices()
            .rev()
            .find(|(_, c)| is_hard_delimiter(*c))
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        let token = &text[token_start..sep_start];
        // The FIRST colon, in decoded space: a soft delimiter after
        // it (`=` in `user:MARKER=foo:bar@host`) sits inside the
        // password candidate, not at a field boundary, so the last
        // colon would move the redaction start past the credential
        // and leave `user:MARKER=host` behind. The whole ambiguous
        // candidate redacts instead; only a soft delimiter before
        // the first colon bounds the span (`url=user:pass@host`
        // keeps its `url=` key, `(user:pass@host` keeps its `(`).
        // The token starts after the last hard delimiter decoded
        // before the colon, so an encoded `/` bounds it like a
        // literal one (`a%2Fb:c@host` redacts from `b`).
        let (decoded, spans, over_cap) = fully_decode_with_spans(token);
        if over_cap {
            // Still encoded past the layer cap: the token is not
            // proven free of a password colon, so the whole token
            // span redacts.
            let end = text[token_start..]
                .find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '<' || c == '>')
                .map(|i| token_start + i)
                .unwrap_or(text.len());
            return Some((token_start, end));
        }
        let Some(colon) = decoded.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let begin = decoded[..colon]
            .iter()
            .rposition(|&byte| is_hard_delimiter_byte(byte))
            .map(|i| i + 1)
            .unwrap_or(0);
        // The span starts after the last soft delimiter (`=`, `,`,
        // `;`, `&`, `|`, brackets) before the first colon, mapped
        // back to raw bytes, so `url=user:pass@host` strips only
        // the userinfo and keeps the `url=` key, and
        // `(user:pass@host` keeps its `(`.
        let span_begin = decoded[begin..colon]
            .iter()
            .rposition(|&byte| is_soft_delimiter_byte(byte))
            .map(|i| begin + i + 1)
            .unwrap_or(begin);
        let span_start = token_start + spans[span_begin].0;
        let end = text[span_start..]
            .find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '<' || c == '>')
            .map(|i| span_start + i)
            .unwrap_or(text.len());
        return Some((span_start, end));
    }
    None
}

/// True when `text` holds an entity reference this layer
/// cannot judge in place: an unknown reference, or one
/// spelling ASCII punctuation outside pair structure. Under
/// HTML decoding such a reference is structural (`&#35;`
/// starts a fragment, `&#64;` ends userinfo, `&#58;` splits
/// it), while URL parsing reads it as literal data, so the
/// two readings disagree on where a credential sits and no
/// span redaction is proven safe. Callers fail closed on the
/// whole unit instead. Pair-structure spellings (`&`, `;`,
/// `=`) are judged by [`split_pairs`] and
/// [`split_pair_assignment`] when `pair_structure` holds;
/// a reference spelling a letter or digit is name/value
/// spelling and is judged decoded.
fn entity_spelling_is_unjudged(text: &str, pair_structure: bool) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some((len, decoded)) = entity_reference_at(&text[i..])
        {
            match decoded {
                None => return true,
                Some(c)
                    if c.is_ascii_punctuation()
                        && !(pair_structure && matches!(c, '&' | ';' | '=')) =>
                {
                    return true;
                }
                Some(_) => {}
            }
            i += len;
            continue;
        }
        i += 1;
    }
    false
}

/// Sanitize credentialed URLs nested in the path or fragment of `url`:
/// the outer authority strip covers only the first authority, so a
/// nested `https://user:pass@evil.example/x` in the path survives it.
/// Each nested span is sanitized the same way as a whole URL, so
/// deeper nesting is handled by recursion; the query is not scanned
/// here — credential query values are redacted separately, and a
/// nested URL in a query value redacts wholesale there. A path
/// or fragment segment that percent-decodes to a credentialed URL
/// redacts wholesale too, the same way encoded credential query
/// values do.
/// The index of the fragment `#` in `url`: a `#` inside an
/// entity reference (`pass&#119;ord`, `&#38;`) is spelling,
/// not the fragment delimiter.
fn fragment_start(url: &str) -> usize {
    let bytes = url.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some((len, _)) = entity_reference_at(&url[i..])
        {
            i += len;
            continue;
        }
        if bytes[i] == b'#' {
            return i;
        }
        i += 1;
    }
    url.len()
}

/// The entity reference opening `text` (`&amp;`, `&#38;`,
/// `&#x26;`): its byte length and the character it spells,
/// or `None` for the character when the reference is not one
/// this layer resolves (an unknown named reference). `None`
/// overall when `text` does not open with a reference. The
/// five predefined entities and character references resolve,
/// the same set name judging resolves
/// ([`decode_name_layer`]), so a structural character spelled
/// as a reference reads as itself wherever pair structure is
/// judged.
fn entity_reference_at(text: &str) -> Option<(usize, Option<char>)> {
    let after = text.strip_prefix('&')?;
    let reference_len = after
        .bytes()
        .take_while(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'#' | b'.' | b'-' | b'_')
        })
        .count();
    let reference = &after[..reference_len];
    if reference.is_empty() || !after[reference_len..].starts_with(';') {
        return None;
    }
    let decoded = match reference {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => reference.strip_prefix('#').and_then(|digits| {
            let value = match digits.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => digits.parse::<u32>().ok(),
            };
            value.and_then(char::from_u32)
        }),
    };
    Some((1 + reference_len + 1, decoded))
}

fn sanitize_nested_path_urls(url: &str) -> String {
    // The query runs from the first `?` before any `#` to the `#`
    // (or the end); nested spans are sanitized in the head and
    // fragment only.
    let frag_at = fragment_start(url);
    let query_at = url[..frag_at].find('?').unwrap_or(frag_at);
    let mut out = String::with_capacity(url.len());
    out.push_str(&sanitize_nested_path(&url[..query_at]));
    out.push_str(&url[query_at..frag_at]);
    out.push_str(&sanitize_nested_fragment(&url[frag_at..]));
    out
}

/// Sanitize nested credentialed URLs in the head of a URL (scheme,
/// authority, and path): raw nested spans are sanitized as whole URLs
/// and a path segment that percent-decodes to a credentialed URL
/// redacts wholesale.
///
/// The outer authority is never scanned: it was already stripped,
/// and its segments are not nested URLs.
/// The index where the path starts in a head (scheme + authority +
/// path): the first `/` after the outer authority — after the scheme
/// (or after `//`, where a `\` ends the authority the same way, or
/// the first `/` of a schemeless URL). Shared by the error and
/// display nested scans, so both agree on where the authority ends.
fn nested_path_start(url: &str) -> usize {
    if let Some(rest) = url.strip_prefix("//") {
        // A backslash ends the authority after `//` the same way a
        // slash does (the scheme-relative branch reads the run as a
        // special scheme's), so a credential after it
        // (`//example.org\user:pass@evil/path`) is path to scan,
        // not head to skip.
        rest.find(['/', '\\']).map(|i| i + 2).unwrap_or(url.len())
    } else if let Some(pos) = url
        .find("://")
        // A `://` only delimits the outer scheme when it appears
        // before any `/`, `?`, or `#` — the same boundary check
        // `sanitize_url_for_error` applies: a nested `://` in the
        // path (`host/path/https://user:pass@evil/x`) is not the
        // outer scheme, and treating it as one copies the nested
        // authority into the untouched head. A nested scheme falls
        // through to the schemeless arm, so the path scan below
        // sanitizes it as a nested span instead.
        .filter(|&pos| !url[..pos].contains(['/', '?', '#']))
    {
        let after = pos + 3;
        url[after..]
            .find('/')
            .map(|i| after + i)
            .unwrap_or(url.len())
    } else {
        url.find('/').unwrap_or(url.len())
    }
}

fn sanitize_nested_path(url: &str) -> String {
    let path_start = nested_path_start(url);
    let (head, path) = url.split_at(path_start);
    let scanned = sanitize_nested_spans_in(path, sanitize_url_for_error);
    let mut out = String::with_capacity(url.len());
    out.push_str(head);
    // A Windows drive path (`C:/...`) is a local path, not a URL:
    // a `user:pass@host` segment in it is filesystem data, never a
    // nested credential, so the segment redaction skips it — the
    // `://` span scan above still runs, since a nested credentialed
    // URL in the path is a credential whatever the outer path is.
    if has_one_letter_scheme(url) {
        out.push_str(&scanned);
    } else {
        out.push_str(&redact_credentialed_segments(&scanned));
    }
    out
}

/// Redact any `/`-separated segment that percent-decodes to a
/// credentialed URL, wholesale. Shared by the path and the fragment:
/// both carry nested URLs the outer authority strip never sees.
/// The check peels encoding layers up to the cap, like the display and
/// query paths already do: a doubly encoded segment decodes once
/// to a still-encoded credentialed URL (`%253A` -> `%3A`), so a
/// single-layer check misses it and the password survives into
/// error output (plusky CR7/CR8 on #1255).
fn redact_credentialed_segments(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            out.push('/');
        }
        if decodes_to_credential_url(segment) {
            out.push_str("[redacted]");
        } else {
            out.push_str(segment);
        }
    }
    out
}

/// Sanitize credentialed URLs nested in the fragment of a URL: the
/// fragment gets the path's treatment — raw nested spans sanitized
/// as whole URLs, then any segment that percent-decodes to a
/// credentialed URL redacted wholesale — plus the query's
/// credential-name rule: a fragment `token=...` value redacts like a
/// query value, because the fragment is displayed wherever the URL
/// is, even though it is never sent to the server.
fn sanitize_nested_fragment(fragment: &str) -> String {
    let Some(content) = fragment.strip_prefix('#') else {
        return fragment.to_string();
    };
    let scanned = sanitize_nested_spans_in(content, sanitize_url_for_error);
    let mut out = String::with_capacity(fragment.len());
    out.push('#');
    out.push_str(&redact_credentialed_segments(&redact_credential_pairs(
        &scanned,
    )));
    out
}

/// Strip only the password from a malformed single-slash URL for
/// display (`https:/user:pass@host/repo` becomes `https:/user@host`),
/// mirroring `strip_single_slash_scheme_user` (which strips the
/// whole userinfo for error context). The scheme rules are the same:
/// at least two characters, so a drive-letter path (`C:/user@host`)
/// passes through unchanged, as does a bare username.
fn strip_single_slash_scheme_password(url: &str) -> String {
    let Some(colon) = url.find(':') else {
        return url.to_string();
    };
    let scheme = &url[..colon];
    if scheme.len() < 2
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return url.to_string();
    }
    let rest = &url[colon + 1..];
    // The separator run after the scheme colon, as in
    // `strip_single_slash_scheme_user`: WHATWG-ignored tab/CR/LF
    // inside it do not hide the password, and a backslash counts
    // for a special scheme. With no slashes at all only a special
    // scheme proceeds, so a drive-letter path never strips.
    let special = is_special_scheme(scheme);
    let (slashes, consumed) = scheme_slash_run(rest, special);
    let after_slash = &rest[consumed..];
    // As in `strip_single_slash_scheme_user`: for a special scheme
    // a backslash ends the authority, and the path's backslashes
    // read as slashes.
    let terminators: &[char] = if special {
        &['/', '?', '#', '\\']
    } else {
        &['/', '?', '#']
    };
    let authority_end = after_slash.find(terminators).unwrap_or(after_slash.len());
    let stripped = strip_password_from_authority(&after_slash[..authority_end]);
    // With no slashes at all only a special scheme proceeds —
    // except when the segment holds a `user:pass@` credential:
    // `ssh:`/`git:` and the other non-special schemes have no `//`
    // form, so the password would otherwise survive into display
    // output while the error path strips the identical string
    // (OCR on the libraries redo). A bare username (`ssh:user@host`)
    // has no password, so the strip above returns `None` and the
    // URL passes through unchanged.
    if slashes == 0 && !special && stripped.is_none() {
        return url.to_string();
    }
    match stripped {
        Some(authority) => {
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..colon + 1 + consumed]);
            out.push_str(&authority);
            out.push_str(&after_slash[authority_end..]);
            out
        }
        None => {
            // As in the `://` branch: for a special scheme the
            // tail normalizes even when no password strips, so a
            // credential after the backslash reaches the nested
            // scan as a path segment with the host intact. For
            // any other scheme a backslash is path data and
            // stays. The strip arm above keeps the raw tail,
            // as in the error path.
            let tail = if special {
                normalize_backslash_path(&after_slash[authority_end..])
            } else {
                after_slash[authority_end..].to_string()
            };
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..colon + 1 + consumed]);
            out.push_str(&after_slash[..authority_end]);
            out.push_str(&tail);
            out
        }
    }
}

/// Strip only the password from any `/`-separated segment that
/// carries a bare `user:pass@host` credential — the display
/// counterpart of `redact_credentialed_segments`, which redacts the
/// whole segment for error context. Display keeps the username (the
/// display contract), so `user:pass@host` becomes `user@host`.
/// A segment with no `:` before its `@` passes through unchanged.
/// A segment that percent-decodes to a credentialed URL is decoded,
/// stripped the display way, and re-encoded as one segment: the
/// password is trivially recoverable from the encoded form, so
/// passing it through leaks it into display output. The re-encoded
/// form decodes to the same nested URL minus the password, so the
/// segment keeps its shape and username; a segment that decodes to
/// a credential-free URL passes through unchanged. Decoding peels
/// one layer at a time up to the cap, so a doubly encoded segment
/// is reduced layer by layer until the credential is gone; a
/// segment still encoded past the cap redacts whole.
fn strip_passwords_from_segments(path: &str) -> String {
    strip_passwords_from_segments_at(path, 0)
}

fn strip_passwords_from_segments_at(path: &str, depth: usize) -> String {
    let mut out = String::with_capacity(path.len());
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            out.push('/');
        }
        if depth >= MAX_ENCODED_LAYERS && percent_decode(segment) != segment {
            // Still encoded past the layer cap: not proven benign,
            // so the segment redacts whole instead of recursing
            // one layer at a time to a fixed point.
            out.push_str("[redacted]");
            continue;
        }
        if percent_decode(segment) != segment && decodes_to_credential_url(segment) {
            let decoded = percent_decode(segment);
            // The decoded value is sanitized as a URL; if it is
            // itself still an encoded credentialed segment (a doubly
            // encoded input decodes one layer at a time, and the
            // display sanitizer never sees a segment without URL
            // structure), reduce it as a segment as well. The
            // recursion depth is the layer count, capped above.
            let stripped = sanitize_url_for_display(&decoded);
            let stripped = strip_passwords_from_segments_at(&stripped, depth + 1);
            out.push_str(&encode_path_segment(&stripped));
            continue;
        }
        match segment.rfind('@') {
            Some(at) => match segment[..at].find(':') {
                Some(colon) if colon > 0 => {
                    out.push_str(&segment[..colon]);
                    out.push_str(&segment[at..]);
                }
                Some(_) => out.push_str(&segment[at + 1..]),
                None => out.push_str(segment),
            },
            None => out.push_str(segment),
        }
    }
    out
}

/// Sanitize credentialed URLs nested in the path or fragment of a URL
/// for display: the display counterpart of `sanitize_nested_path_urls`.
/// Each nested span is sanitized with `sanitize_url_for_display`
/// (password only, username kept), and each path or fragment segment
/// carrying a bare or percent-encoded credential has its password
/// stripped. The query is not scanned here — credential query values
/// are redacted separately.
fn sanitize_display_nested_urls(url: &str) -> String {
    let frag_at = fragment_start(url);
    let query_at = url[..frag_at].find('?').unwrap_or(frag_at);
    let mut out = String::with_capacity(url.len());
    out.push_str(&sanitize_display_nested_path(&url[..query_at]));
    out.push_str(&url[query_at..frag_at]);
    out.push_str(&sanitize_display_nested_fragment(&url[frag_at..]));
    out
}

fn sanitize_display_nested_path(url: &str) -> String {
    let path_start = nested_path_start(url);
    let (head, path) = url.split_at(path_start);
    let scanned = sanitize_nested_spans_in(path, sanitize_url_for_display);
    let mut out = String::with_capacity(url.len());
    out.push_str(head);
    // As in `sanitize_nested_path`: a drive path's segments are
    // filesystem data, so a `user:pass@host` segment in them is
    // not a nested credential — the `://` span scan above still
    // runs.
    if has_one_letter_scheme(url) {
        out.push_str(&scanned);
    } else {
        out.push_str(&strip_passwords_from_segments(&scanned));
    }
    out
}

fn sanitize_display_nested_fragment(fragment: &str) -> String {
    let Some(content) = fragment.strip_prefix('#') else {
        return fragment.to_string();
    };
    let scanned = sanitize_nested_spans_in(content, sanitize_url_for_display);
    let mut out = String::with_capacity(fragment.len());
    out.push('#');
    // A credential-named fragment value redacts for display too,
    // like a query value.
    out.push_str(&strip_passwords_from_segments(&redact_credential_pairs(
        &scanned,
    )));
    out
}
/// Strip only the password from a scheme-relative URL for display
/// (`//user:pass@host/repo` becomes `//user@host`), mirroring the
/// scheme-relative arm of `sanitize_url_for_error` (which strips the
/// whole userinfo). Extra slashes are preserved, as in the error
/// path (`///user:pass@host` becomes `///user@host`).
fn strip_scheme_relative_password(url: &str) -> String {
    let Some(rest) = url.strip_prefix("//") else {
        return url.to_string();
    };
    // The separator run skips WHATWG-ignored tab/CR/LF too, as
    // in the sanitizers.
    let slash_run = scheme_slash_run(rest, true).1;
    let after_slashes = &rest[slash_run..];
    // As in the `://` branch: a backslash ends the authority here
    // too, and the path's backslashes read as slashes.
    let authority_end = after_slashes
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_slashes.len());
    // As in the `://` branch: the tail normalizes even when no
    // password strips, so a credential after the backslash
    // (`//example.org\user:pass@evil/path`) reaches the nested
    // scan as a path segment and strips there, instead of passing
    // through raw with the password in place.
    let tail = normalize_backslash_path(&after_slashes[authority_end..]);
    match strip_password_from_authority(&after_slashes[..authority_end]) {
        Some(authority) => format!("//{}{}{}", &rest[..slash_run], authority, tail),
        None => format!(
            "//{}{}{}",
            &rest[..slash_run],
            &after_slashes[..authority_end],
            tail
        ),
    }
}

/// Strip only the password from a schemeless scp-like URL for display
/// (`user:pass@host/path` becomes `user@host/path`), mirroring
/// `strip_scp_like_user` (which strips the whole user). The authority
/// ends at the first `/`, `?`, or `#`, as there. A bare username
/// (`user@host:path`) has no password and passes through unchanged.
fn strip_scp_like_password(url: &str) -> String {
    let head_end = url.find(['/', '?', '#']).unwrap_or(url.len());
    // A leading `scheme:` on a WHATWG special scheme is not
    // scp-like userinfo: the single-slash strip already owns
    // `scheme:` forms, and re-reading the scheme as a username
    // here drops it (`https:user@host` became `https@host`). Only
    // the special schemes are exempt: for a non-special scheme the
    // `X:BARE@host` spelling is ambiguous between a scheme with a
    // bare username and a user with a password, and the
    // conservative reading strips (`git:MARKER@host` ->
    // `git@host`, plusky CR on #1264). The single-slash arm runs
    // first and claims `scheme:user:pass@` forms, so a password
    // stripped there still keeps its username — this arm only sees
    // strings it left untouched. A bare `user:pass@host` head has
    // no scheme to confuse it with, so it still strips.
    // The comparison is literal (case-insensitive), not the
    // WHATWG-cleaned `is_special_scheme`: a schemeless head has
    // no URL scheme for WHATWG to normalize, so a token corrupted
    // with a tab, CR, LF, or space (`ht\ttps:`, ` https:`) must
    // not read as special — the cleaned comparison exempted it
    // and the password-shaped token leaked into display output
    // while the error path stripped it (OCR NO-GO on 77a3364).
    if let Some(colon) = url[..head_end].find(':') {
        let scheme = &url[..colon];
        if matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "ws" | "wss" | "ftp" | "file"
        ) {
            return url.to_string();
        }
    }
    // An opaque `scheme:address` spelling is not scp-like either:
    // `mailto:user@example.com` is an address, not a remote — see
    // `head_is_opaque_scheme_address`. A bare `user:pass@host/path`
    // still strips: the `/` after the host marks the credential
    // form.
    {
        let head = &url[..head_end];
        let (decoded, _, over_cap) = fully_decode_with_spans(head);
        if !over_cap
            && let Some(at) = decoded.iter().rposition(|&byte| byte == b'@')
            && head_is_opaque_scheme_address(head, &decoded, at, head_end < url.len())
        {
            return url.to_string();
        }
    }
    match strip_password_from_authority(&url[..head_end]) {
        Some(authority) => format!("{authority}{}", &url[head_end..]),
        None => url.to_string(),
    }
}

/// Sanitize every `://`-anchored span in `segment`, left to right:
/// each span runs to the next nested scheme, or the end, and is
/// sanitized the same way as a whole URL. The caller passes only the
/// region after the outer authority (a path, or a fragment), so the
/// outer span itself is never re-sanitized here — a span that runs to
/// the end would otherwise recurse on the same string.
fn sanitize_nested_spans_in(segment: &str, sanitize: fn(&str) -> String) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut rest = segment;
    while let Some(pos) = rest.find("://") {
        let scheme_start = scheme_span_start(rest, pos);
        let span_end = rest[pos + 3..]
            .find("://")
            .map(|i| scheme_span_start(rest, pos + 3 + i))
            .unwrap_or(rest.len());
        out.push_str(&rest[..scheme_start]);
        out.push_str(&sanitize(&rest[scheme_start..span_end]));
        rest = &rest[span_end..];
    }
    out.push_str(rest);
    out
}

/// `section` split into pairs with their separators kept:
/// `&` and `;` separate pairs, spelled literally or as an
/// entity reference (`&amp;`, `&#38;`, `&#x26;`, `&#59;`),
/// while an entity reference spelling a name
/// (`pass&#119;ord`) does not — the pair stays whole and is
/// judged by the name it spells. The separator spelling is
/// preserved in the output.
fn split_pairs(section: &str) -> Vec<(&str, &str)> {
    let bytes = section.as_bytes();
    let mut pairs = Vec::new();
    let mut start = 0;
    let mut separator = "";
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some((len, decoded)) = entity_reference_at(&section[i..]) {
                if matches!(decoded, Some('&' | ';')) {
                    pairs.push((separator, &section[start..i]));
                    separator = &section[i..i + len];
                    start = i + len;
                }
                i += len;
                continue;
            }
            pairs.push((separator, &section[start..i]));
            separator = "&";
            start = i + 1;
        } else if bytes[i] == b';' {
            pairs.push((separator, &section[start..i]));
            separator = ";";
            start = i + 1;
        }
        i += 1;
    }
    pairs.push((separator, &section[start..]));
    pairs
}

/// One pair split at its assignment: `(name, assignment,
/// value)`, where the assignment is a literal `=` or an
/// entity reference spelling one (`token&#61;value`). An
/// entity reference spelling a name character is skipped
/// whole, so the name reaches the judge intact.
fn split_pair_assignment(pair: &str) -> Option<(&str, &str, &str)> {
    let bytes = pair.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            return Some((&pair[..i], &pair[i..=i], &pair[i + 1..]));
        }
        if bytes[i] == b'&'
            && let Some((len, decoded)) = entity_reference_at(&pair[i..])
        {
            if decoded == Some('=') {
                return Some((&pair[..i], &pair[i..i + len], &pair[i + len..]));
            }
            i += len;
            continue;
        }
        i += 1;
    }
    None
}

/// True when `pair`, with its spelling layers peeled
/// (percent, entity, escape — [`decode_name_spelling`]),
/// splits into a credential-named pair the literal pair
/// structure did not show: an encoded separator or
/// assignment (`x=1%26token=value`, `token%3Dvalue`) hides
/// the pair boundary from [`split_pairs`], so the decoded
/// reading is split and judged, and the caller redacts the
/// literal pair instead of guessing where the value ends.
/// A pair still peelable past the layer cap is not proven
/// benign.
fn pair_carries_decoded_credential_pair(pair: &str) -> bool {
    let decoded = decode_name_spelling(pair);
    if decoded == pair {
        return false;
    }
    if decode_name_layer(&decoded) != decoded {
        return true;
    }
    split_pairs(&decoded).into_iter().any(|(_, subpair)| {
        matches!(
            split_pair_assignment(subpair),
            Some((name, _, _)) if is_encoded_credential_name(name)
        )
    })
}

/// Redact credential-carrying `name=value` pairs in a
/// separated section — a query or a fragment: a
/// credential-named value, a value that percent-decodes
/// to a credentialed URL, or a pair whose decoded reading
/// holds a credential-named pair redacts wholesale. Shared by
/// the query redactor and the fragment sanitizers, so both
/// agree on what counts as a credential.
fn redact_credential_pairs(section: &str) -> String {
    let mut out = String::with_capacity(section.len());
    for (separator, pair) in split_pairs(section) {
        out.push_str(separator);
        match split_pair_assignment(pair) {
            Some((name, assignment, _)) if is_encoded_credential_name(name) => {
                out.push_str(name);
                out.push_str(assignment);
                out.push_str("[redacted]");
            }
            Some((name, assignment, value)) if decodes_to_credential_url(value) => {
                // The value is itself a credential-bearing URL,
                // percent-encoded (search expressions embed scmsync
                // URLs in a `match` parameter), possibly more than
                // once: redact the whole value, or the credential
                // survives inside the encoding where the outer
                // sanitizer cannot see it.
                out.push_str(name);
                out.push_str(assignment);
                out.push_str("[redacted]");
            }
            Some((name, assignment, _)) if pair_carries_decoded_credential_pair(pair) => {
                out.push_str(name);
                out.push_str(assignment);
                out.push_str("[redacted]");
            }
            None if pair_carries_decoded_credential_pair(pair) => {
                out.push_str("[redacted]");
            }
            _ => out.push_str(pair),
        }
    }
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
    let query_end = fragment_start(query);
    let (query, tail) = query.split_at(query_end);
    let mut out = String::with_capacity(url.len());
    out.push_str(head);
    out.push_str(&redact_credential_pairs(query));
    out.push_str(tail);
    out
}

/// True when any `name=value` pair in the query or fragment of
/// `url` satisfies `is_credential`: the query runs from the first
/// `?` to the `#` (or the end); the fragment from the first `#`. A
/// pair with no `=` never satisfies it. Shared by the name-only
/// check the free-text scanner uses and the full rule the
/// decoded-URL predicate uses, so the section splitting cannot
/// drift between the two.
fn url_has_pair(url: &str, is_credential: impl Fn(&str, &str) -> bool) -> bool {
    let frag_at = fragment_start(url);
    let query_at = url[..frag_at].find('?');
    let has_pair = |section: &str| {
        split_pairs(section).into_iter().any(|(_, pair)| {
            pair_carries_decoded_credential_pair(pair)
                || match split_pair_assignment(pair) {
                    Some((name, _, value)) => is_credential(name, value),
                    None => false,
                }
        })
    };
    if let Some(at) = query_at
        && has_pair(&url[at + 1..frag_at])
    {
        return true;
    }
    frag_at < url.len() && has_pair(&url[frag_at + 1..])
}

/// True when the query or fragment of `url` holds a credential-named
/// `name=value` pair: `https://evil?token=<redacted>` carries its secret
/// in the query, not in userinfo, so a userinfo-only check misses it
/// (plusky CR on #1255). A non-credential name with a plain value
/// (`?next=bar`) passes through unchanged. The name-only rule is
/// what the free-text scanner gates on: there the rescan sanitizes
/// a nested scheme in place and keeps the shape, while
/// wholesale-sanitizing the span would redact the whole nested URL
/// instead of just its credential - a value that decodes to a
/// credentialed URL is therefore not a gate here; the rescan
/// catches it.
pub(crate) fn url_has_credential_pair(url: &str) -> bool {
    url_has_pair(url, |name, _| is_encoded_credential_name(name))
}

/// Split `url` into its authority and the rest: after a leading
/// `://`, or after a leading `//`, the authority ends at the first
/// `/`, `?`, or `#`; with no scheme the whole string is the rest,
/// so a schemeless smuggle still scans as segments. A `://` in
/// the query or fragment is not the scheme delimiter (see
/// [`after_leading_scheme`]), so the whole string scans instead of
/// the nested URL's tail.
fn split_url_authority(url: &str) -> (&str, &str) {
    let Some(after_scheme) = after_leading_scheme(url).or_else(|| url.strip_prefix("//")) else {
        return ("", url);
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    (
        &after_scheme[..authority_end],
        &after_scheme[authority_end..],
    )
}

/// True when `url` smuggles a credentialed URL where the load-time
/// refusals cannot see it: in the authority itself, in a query or
/// fragment pair value, or in a `/`-separated segment after the
/// authority. The shared gate for the load boundary
/// (`as_instances_table`, `validate_endpoint_url`), so the two
/// entry points to the verbatim merged render agree on what
/// counts as nested.
///
/// The three positions: an encoded `?` in the authority
/// (`api.example.org%3Fnext%3Dhttps%253A...`) hides a whole nested
/// query where no pair or segment scan looks; a pair value holds a
/// nested credentialed URL whole, literal or encoded
/// (`?next=https://evil/?token=<redacted>`,
/// `?next=https%3A%2F%2Fevil%2F%3Ftoken%3D...`); a segment holds
/// one encoded (`/r/https%3A%2F%2Fevil%2F%3Ftoken%3D...`) or a
/// literal credential piece (`/https://user:pass@evil/x`). All of
/// them decode — one layer at a time — to a credentialed URL
/// under [`decodes_to_credential_url`], which also covers
/// doubly encoded values.
///
/// There is deliberately no `%` gate here, unlike the
/// free-text `span_has_encoded_credential`: that gate exists
/// because the rescan sanitizes a literal nested URL in place and
/// keeps its shape, so only an encoded one is invisible to it.
/// The load boundary has no rescan — the merged render prints
/// the loaded string verbatim — so a literal nested credential
/// leaks exactly like an encoded one and is refused the same
/// way. A nested URL with no credential still passes.
pub(crate) fn url_has_nested_credential_url(url: &str) -> bool {
    let (authority, tail) = split_url_authority(url);
    if decodes_to_credential_url(authority) {
        return true;
    }
    if url_has_pair(url, |_, value| decodes_to_credential_url(value)) {
        return true;
    }
    tail.split('/').any(decodes_to_credential_url)
}

/// True when a `//` span carries an encoded credential the literal
/// gate cannot see: a `/`-separated segment after the authority, or
/// a query/fragment pair value, that holds a `%` and percent-decodes
/// to a credentialed URL. The segment scan covers path and fragment
/// segments (`//host/r/https%253A...`, `//host/r#https%253A...`);
/// the pair scan covers whole query/fragment values, including one
/// holding a literal `/` (`?next=https%253A.../x%253Ftoken=...`)
/// that the segment split would cut in two. The `%` is load-bearing:
/// a literal nested URL (`?next=https://user:pass@evil/x`) decodes
/// to a credentialed URL too, but the rescan sanitizes just its
/// credential and keeps the shape — wholesale-sanitizing the span
/// would redact the whole nested URL instead. Only an encoded value
/// is invisible to the rescan, so only an encoded one takes this
/// gate. The authority is scanned too: an encoded userinfo separator
/// there (`//user:pass%40host`) is invisible to the literal `@`
/// check, and the whole-URL sanitizer now strips it, so the gate
/// must trigger on it — that was the follow-up work on the authority
/// strip (OCR follow-up on #1255, head a7c9576).
fn span_has_encoded_credential(span: &str, authority_end: usize) -> bool {
    if authority_has_userinfo(&span[2..authority_end]) {
        return true;
    }
    if span[authority_end..]
        .split('/')
        .any(|segment| segment.contains('%') && decodes_to_credential_url(segment))
    {
        return true;
    }
    url_has_pair(span, |_, value| {
        value.contains('%') && decodes_to_credential_url(value)
    })
}

/// True when `value` percent-decodes to a URL whose authority
/// carries userinfo, or whose query or fragment carries a
/// credential-named value: the decoded URL has a scheme and an `@` in
/// its authority, or a `token=<redacted> pair after its `?` or `#`. A
/// decoded URL with neither is not a credential and passes through
/// unchanged.
///
/// The scheme form alone is not enough: the scmsync-prefix search
/// accepts a scheme-relative or schemeless prefix, so the decoded
/// match value can carry a credential with no `://` in it at all
/// (`//user:pass@host/repo`, `user:pass@host/repo`). Both forms
/// redact the same way — the whole value, at the diagnostic
/// boundary only; the request itself is never modified.
/// True when `value` percent-decodes — one layer at a time, up
/// to the layer cap — to a credentialed URL. A doubly encoded
/// value decodes once to a still-encoded credentialed URL, so a
/// single decode misses it; a value still peelable past the cap
/// counts as a credential, since it is not proven benign.
fn decodes_to_credential_url(segment: &str) -> bool {
    decodes_to_credential_url_at(segment, 0)
}

fn decodes_to_credential_url_at(segment: &str, depth: usize) -> bool {
    if depth >= MAX_ENCODED_LAYERS {
        // Nested pair values recurse here; past the cap the value
        // is not proven benign and counts as a credential.
        return percent_decode(segment) != segment;
    }
    let mut current = segment.to_string();
    for _ in 0..MAX_ENCODED_LAYERS {
        if value_decodes_to_credential_url(&current, depth) {
            return true;
        }
        let decoded = percent_decode(&current);
        if decoded == current {
            return false;
        }
        current = decoded;
    }
    // Still peelable past the cap: fail closed.
    percent_decode(&current) != current
}

fn value_decodes_to_credential_url(value: &str, depth: usize) -> bool {
    let decoded = percent_decode(value);
    // A `scheme://` URL whose authority carries userinfo.
    if let Some(scheme_end) = decoded.find("://") {
        let rest = &decoded[scheme_end + 3..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if rest[..authority_end].contains('@') {
            return true;
        }
    }
    // A scheme-relative URL (`//user:pass@host/...`): the authority
    // after the `//` carries the userinfo, and no `://` appears.
    if let Some(relative) = decoded.find("//") {
        let rest = &decoded[relative + 2..];
        let authority_end = rest.find(['/', '?', '#', '\'', '"']).unwrap_or(rest.len());
        if rest[..authority_end].contains('@') {
            return true;
        }
    }
    // A URL whose credential sits in the query or fragment, not in
    // userinfo (`https://evil?token=<redacted>`): neither authority
    // check sees an `@`, so the segment survives into error output
    // and passes the meta validators, which compare sanitizer output
    // to input (plusky CR on #1255). The URL shape (`://` or a
    // leading `//`) must be present: a bare `?token=<redacted> value
    // is not a nested URL. The pair rule here is the full one - a
    // credential-named value, or a value that percent-decodes to a
    // credentialed URL (`?next=https://evil?token=<redacted>`) - the
    // same rule `redact_credential_pairs` applies to direct queries.
    // A decoded segment has no rescan, so wholesale redaction is
    // the only safe action; the value check recurses through the
    // shared predicate on a strictly shorter string each level (a
    // query value), so it terminates.
    if (decoded.contains("://") || decoded.starts_with("//"))
        && url_has_pair(&decoded, |name, value| {
            is_encoded_credential_name(name) || decodes_to_credential_url_at(value, depth + 1)
        })
    {
        return true;
    }
    // A schemeless URL (`user:pass@host/...`): no `://` and no
    // leading `//` to anchor on.
    decoded_contains_bare_userinfo(&decoded)
}

/// True when `decoded` carries a bare `user:pass@host` credential:
/// for some `@`, the token before it — bounded by a hard delimiter
/// (whitespace, a quote or bracket, `/`, `?`, or `#`) — holds a
/// `:`. The walk covers every `@` in the value, so an XPath match
/// expression (`contains(@name,'user:pa!MARKER@host')`) redacts:
/// the `@name` token is empty, and the credential token holds the
/// colon. There is no password character allowlist inside the
/// token: any `:` in the token marks userinfo, whatever the password
/// holds (`!`, `=`, `@`, `(`, `[`). A password holding a hard
/// delimiter (`/`, `?`, `#`, whitespace, or a quote) splits the
/// token and survives: a deliberate skip — `/`, `?`, and `#`
/// terminate the authority.
/// A bare `user@host` (no colon) and a `host:port` after an `@`
/// (`git@host:8443/path@x`) do not redact. Over-matching only
/// redacts more of a diagnostic value, which is the safe direction.
fn decoded_contains_bare_userinfo(decoded: &str) -> bool {
    for (at, _) in decoded.match_indices('@') {
        let token_start = decoded[..at]
            .char_indices()
            .rev()
            .find(|(_, c)| is_hard_delimiter(*c))
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if decoded[token_start..at].contains(':') {
            return true;
        }
    }
    false
}

/// A delimiter that bounds a userinfo token on both sides: the token
/// holds no whitespace, quote, `/`, `?`, or `#`. Brackets are not
/// hard delimiters: a password may hold `(` or `[` (RFC 3986
/// sub-delims), so the token extends past them — the span still
/// starts after the bracket, which is a soft delimiter. Shared by
/// the decoded-match check and the free-text span finder, so the two
/// paths agree on what a token is.
fn is_hard_delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '/' | '?' | '#')
}

/// The path + query of `url`, with any userinfo stripped (a URL with
/// embedded credentials must never reach a debug line). A URL with
/// no path yields `/`. The scheme and authority are dropped: the
/// host already appears in the startup config line, and the path is
/// the diagnostic.
pub fn url_path(url: &str) -> String {
    let safe = sanitize_url_for_error(url);
    // A `://` only delimits a scheme when it appears before any
    // `/`, `?`, or `#`: a nested `://` in the query belongs to a
    // nested URL and must not win over the outer authority
    // (`//user:pass@host/path?next=https://example.org` names
    // `/path`, not `/`).
    if let Some(pos) = safe
        .find("://")
        .filter(|&pos| !safe[..pos].contains(['/', '?', '#']))
    {
        let after_scheme = &safe[pos + 3..];
        return match after_scheme.find('/') {
            Some(pos) => after_scheme[pos..].to_string(),
            None => "/".to_string(),
        };
    }
    // Scheme-relative (`//host/path`) or schemeless (`host/path`):
    // the authority is the first segment, so the path starts at the
    // first `/` after it — bounded by `?`/`#`, so a query-only
    // value (`host?next=https://...`) still names `/`.
    let start = if safe.starts_with("//") { 2 } else { 0 };
    let body = &safe[start..];
    match body.find(['/', '?', '#']) {
        Some(pos) if body[pos..].starts_with('/') => body[pos..].to_string(),
        _ => "/".to_string(),
    }
}

/// The shared credential-name stems every redaction surface
/// judges by: argv flags, JSON keys, XML element and attribute
/// names, `name` attribute values, form and URL pair names, and
/// bare assignments all read this one table, so a stem cannot
/// exist on one surface and leak on another. The auth scheme
/// names are stems too: a value under a bare `bearer`/`basic`
/// name is the scheme's credential with the scheme word as its
/// name. Bare `auth` is deliberately not a stem: it would
/// redact every `<author>` name.
const CREDENTIAL_NAME_STEMS: &[&str] = &[
    "user",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "token",
    "secret",
    "credential",
    "signature",
    "sessionid",
    "cookie",
    "apikey",
    "authorization",
    "accesskey",
    "privatekey",
    "bearer",
    "basic",
    "digest",
    "negotiate",
    "response",
];

/// The placeholder an unknown entity reference leaves in a
/// canonical name: the reference stands for whatever its
/// declaration held, so the name is unresolvable and
/// [`is_credential_name`] fails closed on it.
const UNRESOLVABLE_NAME: char = '\u{E000}';

/// One spelling layer peeled from a name: percent-decoding,
/// XML entity references (the five predefined and character
/// references decode; an unknown reference becomes
/// [`UNRESOLVABLE_NAME`]), and backslash escapes (`\uXXXX`,
/// `\u{...}`, `\xXX`, any other escaped character literal).
fn decode_name_layer(name: &str) -> String {
    let percent = percent_decode(name);
    let mut out = String::with_capacity(percent.len());
    let mut chars = percent.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '&' => {
                let mut reference = String::new();
                let mut closed = false;
                for next in chars.by_ref() {
                    if next == ';' {
                        closed = true;
                        break;
                    }
                    if !(next.is_ascii_alphanumeric() || matches!(next, '#' | '.' | '-' | '_')) {
                        reference.push(next);
                        break;
                    }
                    reference.push(next);
                }
                if !closed || reference.is_empty() {
                    out.push('&');
                    out.push_str(&reference);
                    continue;
                }
                match reference.as_str() {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "apos" => out.push('\''),
                    "quot" => out.push('"'),
                    _ => {
                        let decoded = reference.strip_prefix('#').and_then(|digits| {
                            let value = match digits.strip_prefix(['x', 'X']) {
                                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                                None => digits.parse::<u32>().ok(),
                            };
                            value.and_then(char::from_u32)
                        });
                        out.push(decoded.unwrap_or(UNRESOLVABLE_NAME));
                    }
                }
            }
            '\\' => match chars.next() {
                Some('u') => {
                    let mut digits = String::new();
                    if chars.peek() == Some(&'{') {
                        chars.next();
                        for next in chars.by_ref() {
                            if next == '}' {
                                break;
                            }
                            digits.push(next);
                        }
                    } else {
                        for _ in 0..4 {
                            match chars.next() {
                                Some(next) => digits.push(next),
                                None => break,
                            }
                        }
                    }
                    match u32::from_str_radix(&digits, 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        Some(decoded) => out.push(decoded),
                        None => out.push(UNRESOLVABLE_NAME),
                    }
                }
                Some('x') => {
                    let digits: String = chars.by_ref().take(2).collect();
                    match u32::from_str_radix(&digits, 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        Some(decoded) => out.push(decoded),
                        None => out.push(UNRESOLVABLE_NAME),
                    }
                }
                Some(other) => out.push(other),
                None => {}
            },
            other => out.push(other),
        }
    }
    out
}

/// `name` with its spelling layers peeled to a fixed point
/// (capped), punctuation kept: the form scheme words and
/// token prefixes are judged by, so an entity- or
/// escape-spelled `Bearer`/`ghp_` reads as itself.
pub(crate) fn decode_name_spelling(name: &str) -> String {
    let mut current = name.to_string();
    for _ in 0..MAX_ENCODED_LAYERS {
        let decoded = decode_name_layer(&current);
        if decoded == current {
            break;
        }
        current = decoded;
    }
    current
}

/// True when `c` is invisible formatting a name can be split
/// with without changing how it reads: zero-width and bidi
/// marks, word joiner, BOM, soft hyphen, combining marks, and
/// the Unicode Tags block.
pub(crate) fn is_name_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{0300}'..='\u{036f}'
        | '\u{061c}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// The canonical form a name is judged by, shared by every
/// surface: spelling layers peeled to a fixed point (capped;
/// a name still peelable past the cap carries
/// [`UNRESOLVABLE_NAME`] and fails closed), case folded,
/// fullwidth ASCII folded, and separators, quoting, and
/// invisible format characters dropped, so `api_key`,
/// `api.key`, `pass&#119;ord`, `pass\u{200b}word`, and
/// `tok\u0065n` all compare as the name they spell.
pub(crate) fn normalize_name(name: &str) -> String {
    let mut current = name.to_string();
    for _ in 0..MAX_ENCODED_LAYERS {
        let decoded = decode_name_layer(&current);
        if decoded == current {
            break;
        }
        current = decoded;
    }
    if decode_name_layer(&current) != current {
        current.push(UNRESOLVABLE_NAME);
    }
    current
        .chars()
        .filter_map(|c| {
            let c = match c {
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                '\u{3000}' => ' ',
                other => other,
            };
            if is_name_format_char(c) || matches!(c, '-' | '_' | ' ' | '"' | '\'' | '.' | ':' | '/')
            {
                None
            } else {
                Some(c)
            }
        })
        .collect::<String>()
        .to_lowercase()
}

/// True when `name` (an argv flag, attribute, JSON key,
/// element, pair name, or bare `name: value` name) is
/// credential-bearing under the shared stem table, judged by
/// its canonical form ([`normalize_name`]). The match is
/// `contains`, not equality: `secret_key`, `password_hash`,
/// and `token_value` are credentials too. A name an unknown
/// entity or an unpeelable encoding layer makes unresolvable
/// fails closed. Over-matching only redacts more, which is
/// the safe direction. The match is on the name only; the
/// value is never inspected.
/// Short credential names judged as whole name parts only:
/// `auth` as a stem would redact every `author`, `key` every
/// `monkey`. A part is a run of alphanumerics between
/// separators, so `x-auth`, `api-key`, and `session_id` hit
/// while `author` and `monkey` do not.
const CREDENTIAL_NAME_PARTS: &[&str] = &[
    "auth", "session", "key", "jwt", "otp", "sid", "private", "refresh",
];

pub(crate) fn is_credential_name(name: &str) -> bool {
    let normalized = normalize_name(name);
    if normalized.contains(UNRESOLVABLE_NAME)
        || CREDENTIAL_NAME_STEMS
            .iter()
            .any(|candidate| normalized.contains(candidate))
    {
        return true;
    }
    let decoded = decode_name_spelling(name);
    decoded
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| {
            CREDENTIAL_NAME_PARTS
                .iter()
                .any(|candidate| part.eq_ignore_ascii_case(candidate))
        })
}

/// True when free text carries a credential assignment: a
/// credential stem or name part immediately followed by a
/// separator in the folded text — case folded, fullwidth
/// folded, separators and invisible format characters dropped,
/// so `api key=`, `api.key:` and `pass\u{200b}word=` read as
/// the assignment they spell, and attached punctuation
/// (`password]value`) counts as the separator it is. The
/// caller peels encoding layers
/// first ([`decode_name_spelling`]); an unresolvable name
/// sentinel in the text also counts, failing closed. This is a
/// detector for whole-leaf masking/suppression, never a
/// span redactor: over-matching only masks more.
pub(crate) fn text_has_credential_assignment(text: &str) -> bool {
    if text.contains(UNRESOLVABLE_NAME) {
        return true;
    }
    // Two foldings judged: separators dropped (`api.key=`
    // reads `apikey=`) and attached punctuation kept as a
    // separator marker (`password]value`, `token/value` read
    // as assignments). Whitespace never marks: `user not
    // found` is prose, not an assignment.
    let chars: Vec<char> = text.chars().collect();
    let folded_char = |c: char| -> Option<char> {
        let c = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            _ => c,
        };
        if c.is_ascii_alphanumeric() {
            Some(c.to_ascii_lowercase())
        } else {
            None
        }
    };
    let mut dropped = String::new();
    let mut marked = String::new();
    for (index, &c) in chars.iter().enumerate() {
        if let Some(folded) = folded_char(c) {
            dropped.push(folded);
            marked.push(folded);
            continue;
        }
        if c == '=' || c == ':' {
            dropped.push(c);
            marked.push(c);
            continue;
        }
        if c.is_whitespace() || is_name_format_char(c) || matches!(c, '-' | '_' | '.') || c == '~' {
            // Name separators glue a name together; they do
            // not separate a name from a value.
            continue;
        }
        let prev_alnum = index > 0 && folded_char(chars[index - 1]).is_some();
        let next_alnum = chars
            .get(index + 1)
            .is_some_and(|&next| folded_char(next).is_some());
        if prev_alnum && next_alnum {
            marked.push(':');
        }
    }
    let stems = CREDENTIAL_NAME_STEMS
        .iter()
        .copied()
        .chain(CREDENTIAL_NAME_PARTS.iter().copied());
    stems.into_iter().any(|stem| {
        [dropped.as_str(), marked.as_str()].iter().any(|folded| {
            folded.contains(&format!("{stem}=")) || folded.contains(&format!("{stem}:"))
        })
    })
}

/// True when `name` is credential-bearing under the shared
/// judge. Kept as the URL pair-name entry point; the judge
/// itself peels percent-encoding layers, so pair names and
/// structured names cannot drift.
fn is_encoded_credential_name(name: &str) -> bool {
    is_credential_name(name)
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
/// kept — it names a different instance. An encoded userinfo
/// (`user:pass%40host`) strips the same way: it names the same host.
pub(crate) fn normalize_authority(authority: &str, scheme: &str) -> String {
    let hostport = strip_userinfo_from_authority(authority).unwrap_or(authority);
    let default_port = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => "",
    };
    hostport
        .strip_suffix(default_port)
        .unwrap_or(hostport)
        .to_string()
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

/// The value of one hex digit, for byte-level percent decoding.
fn hex_digit_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decode `%XX` sequences one layer at a time, up to the layer
/// cap, tracking for each decoded byte the raw byte span it came
/// from, so a separator found in decoded space maps back to the raw
/// string: `%40` decodes to `@` with span (0, 3), `%2540` decodes
/// once to `%40` and again to `@` with span (0, 5). Byte-level, not
/// `percent_decode`: only ASCII `@` (0x40) and `:` (0x3A) are ever
/// searched for, and a decoded byte is never re-interpreted as
/// UTF-8 — a malformed sequence stays literal, as there. The
/// third return value reports a value still holding encoded
/// layers past the cap; callers fail closed on it.
fn fully_decode_with_spans(value: &str) -> (Vec<u8>, Vec<(usize, usize)>, bool) {
    let mut bytes = value.as_bytes().to_vec();
    let mut spans: Vec<(usize, usize)> = (0..bytes.len()).map(|i| (i, i + 1)).collect();
    for _ in 0..MAX_ENCODED_LAYERS {
        let mut next = Vec::with_capacity(bytes.len());
        let mut next_spans = Vec::with_capacity(bytes.len());
        let mut decoded_any = false;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) =
                    (hex_digit_value(bytes[i + 1]), hex_digit_value(bytes[i + 2]))
            {
                next.push(hi * 16 + lo);
                next_spans.push((spans[i].0, spans[i + 2].1));
                decoded_any = true;
                i += 3;
                continue;
            }
            next.push(bytes[i]);
            next_spans.push(spans[i]);
            i += 1;
        }
        if !decoded_any {
            return (bytes, spans, false);
        }
        bytes = next;
        spans = next_spans;
    }
    // Past the cap the value may still hold encoded layers: the
    // caller fails closed instead of trusting the partial decode.
    let over_cap = bytes.windows(3).any(|window| {
        window[0] == b'%'
            && hex_digit_value(window[1]).is_some()
            && hex_digit_value(window[2]).is_some()
    });
    (bytes, spans, over_cap)
}

/// The raw byte index where the host starts in `authority` — just
/// past the last userinfo separator — or `None` when the authority
/// carries no userinfo. A literal `@` wins: the raw parse defines
/// the split, and an encoded `@` after it is host data (`user@ho%40st`
/// names host `ho%40st`, not `st`). With no literal `@`, the
/// authority is decoded layer by layer and the last `@` in the
/// decoded form is the separator, mapped back to the raw string
/// through the decode spans: `user:MARKER%40host` strips to `host`,
/// and so does `user:MARKER%2540host`. The host itself is returned
/// in its raw spelling — only the userinfo is gone.
fn authority_host_start(authority: &str) -> Option<usize> {
    if let Some(at) = authority.rfind('@') {
        return Some(at + 1);
    }
    let (decoded, spans, over_cap) = fully_decode_with_spans(authority);
    if over_cap {
        // Still encoded past the layer cap: no host is proven, so
        // the whole authority strips.
        return Some(authority.len());
    }
    decoded
        .iter()
        .rposition(|&byte| byte == b'@')
        .map(|at| spans[at].1)
}

/// The authority with any userinfo stripped, or `None` when it
/// carries none: the host alone, in its raw spelling. The shared
/// strip every authority handler uses — the error and display
/// sanitizers, the authority validator, and the host extractors —
/// so an encoded userinfo cannot pass one of them while another
/// strips it.
fn strip_userinfo_from_authority(authority: &str) -> Option<&str> {
    authority_host_start(authority).map(|start| &authority[start..])
}

/// True when `authority` carries userinfo — a literal `@`, or a
/// percent-encoded one (`%40`, `%2540`) that decodes to one. The
/// check the validators and debug guards share, so an encoded
/// userinfo cannot pass a gate the literal form would fail.
pub(crate) fn authority_has_userinfo(authority: &str) -> bool {
    authority_host_start(authority).is_some()
}

/// True when a malformed single-slash scheme URL
/// (`https:/user:pass@host/path`) carries userinfo in the first
/// segment after the one slash. The scheme check mirrors
/// `strip_single_slash_scheme_user`: at least two characters, so
/// a drive-letter path (`C:/user@host`) never counts.
fn single_slash_scheme_has_userinfo(text: &str) -> bool {
    let Some(colon) = text.find(':') else {
        return false;
    };
    let scheme = &text[..colon];
    if scheme.len() < 2
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return false;
    }
    let rest = &text[colon + 1..];
    // The separator run after the scheme colon, as in the
    // strips: WHATWG-ignored tab/CR/LF inside it do not hide
    // the userinfo.
    let special = is_special_scheme(scheme);
    let (slashes, consumed) = scheme_slash_run(rest, special);
    if slashes == 0 && !special {
        return false;
    }
    let after_slash = &rest[consumed..];
    let authority_end = after_slash
        .find(['/', '?', '#'])
        .unwrap_or(after_slash.len());
    authority_has_userinfo(&after_slash[..authority_end])
}

/// True when `text` carries userinfo in any position a URL reader
/// could take for the authority: the `scheme://` authority, a
/// scheme-relative `//` authority, or — when the authority is empty
/// — the first path segment (`https:///user:pass@host`), where the
/// credential sits one `/` past where the authority check looks.
/// A malformed single-slash scheme (`https:/user:pass@host/path`)
/// puts the authority after the one slash, so the first segment
/// there counts too. The check is decode-aware, like
/// `authority_has_userinfo`, so an encoded `@` counts; an `@` in a
/// later path segment is data, not userinfo, and never counts.
/// Extra slashes do not hide the authority: the sanitizer reads it
/// after the slash run, and so does this check. A `://` in the
/// query or fragment is not the scheme delimiter: the check reads
/// the leading scheme first, so a query-supplied delimiter cannot
/// hide the original userinfo (plusky CR on #1255).
pub(crate) fn url_text_has_userinfo(text: &str) -> bool {
    // Scheme-relative (`//user:pass@host`): the authority follows
    // the `//`, after the separator run (extra slashes and
    // WHATWG-ignored tab/CR/LF, as in the sanitizers).
    if let Some(rest) = text.strip_prefix("//") {
        let slash_run = scheme_slash_run(rest, true).1;
        let after_slashes = &rest[slash_run..];
        let authority_end = after_slashes
            .find(['/', '?', '#'])
            .unwrap_or(after_slashes.len());
        return authority_has_userinfo(&after_slashes[..authority_end]);
    }
    // The `://` counts only when it is the leading scheme
    // delimiter: a query-supplied one belongs to the nested URL,
    // and splitting on it reads the nested host instead of the
    // original authority (plusky CR on #1255).
    let Some(after_scheme) = after_leading_scheme(text) else {
        // No `://`: a malformed single-slash scheme
        // (`https:/user:pass@host/path`) still carries its
        // authority after the one slash — the first segment
        // there, not a later one. The scheme shape mirrors
        // `strip_single_slash_scheme_user`, so a drive-letter
        // path (`C:/user@host`) is not a scheme and passes
        // through.
        return single_slash_scheme_has_userinfo(text);
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    if authority_has_userinfo(&after_scheme[..authority_end]) {
        return true;
    }
    // Empty authority (`https:///user:pass@host`): the credential
    // sits in the first path segment. A `?` or `#` first means
    // there is no path segment to check.
    if authority_end == 0 {
        // The segment starts after the separator run, as in the
        // sanitizers: WHATWG-ignored tab/CR/LF between the
        // slashes do not hide the credential in the first
        // segment.
        let scheme = text.split("://").next().unwrap_or("");
        let slash_run = scheme_slash_run(after_scheme, is_special_scheme(scheme)).1;
        let after_slashes = &after_scheme[slash_run..];
        let segment_end = after_slashes
            .find(['/', '?', '#'])
            .unwrap_or(after_slashes.len());
        return authority_has_userinfo(&after_slashes[..segment_end]);
    }
    false
}

/// The authority with only the password stripped, for display:
/// `user:pass@host` becomes `user@host`, and a bare username is
/// kept. Returns `None` when there is no password to strip (no
/// userinfo, or a bare username).
/// A literal `@` defines the split, as before: userinfo splits on
/// the raw `:` (RFC 3986 section 3.2.1), so an encoded `:` in the
/// userinfo is username data, not a password separator —
/// `user%3As3cret-pw@host` keeps its username whole. Only with no
/// literal `@` does the split run in decoded space, mapped back to
/// raw bytes: the username is the raw spelling of the decoded text
/// before the first `:` in the userinfo, the host the raw spelling
/// after the last `@`. A decoded `://` before the separator is a
/// scheme, not a username: the userinfo starts after it, so a
/// doubly encoded segment (which decodes to a whole URL) splits at
/// its userinfo colon, not its scheme colon. A userinfo starting
/// with `:` (`:pass@host`) has no username to keep, so the whole
/// userinfo drops, as does an empty userinfo (`@host`) — the same
/// degenerate cases the literal split handled.
fn strip_password_from_authority(authority: &str) -> Option<String> {
    // A literal `@` wins: the raw parse defines the split, and an
    // encoded `@` after it is host data.
    if let Some(at) = authority.rfind('@') {
        return match authority[..at].find(':') {
            Some(colon) if colon > 0 => {
                Some(format!("{}@{}", &authority[..colon], &authority[at + 1..]))
            }
            Some(_) => Some(authority[at + 1..].to_string()),
            None if at == 0 => Some(authority[at + 1..].to_string()),
            None => None,
        };
    }
    // No literal `@`: the separator is encoded, so the split runs
    // in decoded space.
    let (decoded, spans, over_cap) = fully_decode_with_spans(authority);
    if over_cap {
        // Still encoded past the layer cap: no part of the
        // authority is proven safe to keep.
        return Some(String::new());
    }
    let at = decoded.iter().rposition(|&byte| byte == b'@')?;
    let scheme_end = decoded[..at]
        .windows(3)
        .rposition(|window| window == b"://")
        .map(|i| i + 3)
        .unwrap_or(0);
    let colon = decoded[scheme_end..at]
        .iter()
        .position(|&byte| byte == b':')
        .map(|i| i + scheme_end);
    match colon {
        Some(c) if c == scheme_end => Some(authority[spans[at].1..].to_string()),
        Some(c) => Some(format!(
            "{}@{}",
            &authority[..spans[c].0],
            &authority[spans[at].1..]
        )),
        None if at == scheme_end => Some(authority[spans[at].1..].to_string()),
        None => None,
    }
}

/// The raw byte end of an encoded `@` starting at `start` in `text`,
/// or `None` when no encoded `@` starts there: the first decoded
/// byte of the run at `start` is `@`, through however many nested
/// layers spell it, up to the cap. A `%` that starts no encoded
/// `@` (`100% off`, `%4G`) is not a separator.
fn encoded_at_separator(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes[start] != b'%' {
        return None;
    }
    // Only the first decoded byte matters, and a nested encoding
    // of it spells one `%25` per layer before the final hex pair
    // (`%40`, `%2540`, `%252540`), so the walk reads one hex pair
    // per layer instead of decoding the whole run at every `%`.
    let mut pair = start + 1;
    for _ in 0..MAX_ENCODED_LAYERS {
        let (Some(hi), Some(lo)) = (
            bytes.get(pair).and_then(|b| hex_digit_value(*b)),
            bytes.get(pair + 1).and_then(|b| hex_digit_value(*b)),
        ) else {
            return None;
        };
        match hi * 16 + lo {
            b'@' => return Some(pair + 2),
            b'%' => pair += 2,
            _ => return None,
        }
    }
    // Still nested past the layer cap: a candidate separator, so
    // the token check fails closed on the over-cap token instead
    // of passing the value through.
    Some(start + 1)
}

/// Byte-level twin of `is_hard_delimiter`, for decoded bytes: a
/// decoded byte is a hard delimiter when it is ASCII whitespace or
/// one of `" ' < > / ? #`. Only ASCII is consulted — a delimiter
/// reached through decoding comes from a `%XX` sequence, which
/// decodes to one byte.
fn is_hard_delimiter_byte(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b'"' | b'\'' | b'<' | b'>' | b'/' | b'?' | b'#')
}

/// A delimiter that bounds the start of a userinfo span but not the
/// token: `=`, `,`, `;`, `&`, `|`, and brackets. The token extends
/// past them (a password may hold `=` or `(`), but the span starts
/// after the last one before the colon, so `url=user:pass@host`
/// strips only the userinfo and keeps the `url=` key, and `(user:pass@host` keeps its `(`.
/// Byte-level, for decoded bytes — see `is_hard_delimiter_byte`.
fn is_soft_delimiter_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'=' | b',' | b';' | b'&' | b'|' | b'(' | b')' | b'[' | b']' | b'{' | b'}'
    )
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
        assert_eq!(normalize_authority("user:MARKER%40host", "https"), "host");
        assert_eq!(normalize_authority("user@host:443", "https"), "host");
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
