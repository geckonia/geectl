//! The debug channel: one coherent `--debug` stream on stderr.
//!
//! The channel carries human-readable lines, one per event, in time
//! order: HTTP attempts (method, path, status or error kind,
//! duration, attempt against the retry budget), read-after-write
//! retry probes, and library decision points (dedup checks, the
//! DryRun guard, endpoint selection, the accept-state check before a
//! retried `change_state`). The machine-readable verdict already
//! exists (the JSON error payload plus the exit code), so debug lines
//! are for a human diagnosing a run, never for parsing.
//!
//! The sink ([`Debug`]) is the public handle: an enabled flag plus
//! pre-formed lines. Call sites check `enabled()` before formatting,
//! so there is zero cost when the channel is off. The sink takes
//! pre-formed lines only — never a header map, never a credential
//! value — so a secret cannot reach it by accident.
//!
//! The emit path goes through the [`log`] facade, to a minimal
//! bespoke [`log::Log`] backend installed by [`install`] that writes
//! the plain human line to stderr. There is no `env_logger`, no
//! `RUST_LOG` semantics, and no level beyond the single channel:
//! the backend accepts only records from this module (the target of
//! the `log::debug!` in [`Debug::emit`]) — another crate's `debug!`
//! records (ureq's, on every request) are dropped, so the channel
//! never prints foreign logs. Debug never fails a run: a stderr
//! write failure is ignored, like `write_error` in the binary.
//!
//! Request and response bodies are never printed by default. Behind
//! `--debug-body` only, a body is printed size-capped
//! ([`DEBUG_BODY_CAP`] bytes, with a truncation marker) and
//! credential-redacted ([`redact_body`], credential values only —
//! everything else passes through); headers are never printed, and a body that
//! looks binary is shown as `<binary body, N bytes>` and never
//! dumped.

use std::io::Write;
use std::sync::{Arc, Mutex, Once};

/// The maximum number of body bytes printed behind `--debug-body`.
/// A longer body is truncated at a character boundary with a marker
/// naming the total length.
pub const DEBUG_BODY_CAP: usize = 2048;

/// The debug sink: the public handle the library's call sites use.
///
/// `enabled` turns the channel on; `bodies` additionally prints
/// request/response bodies (the `--debug-body` flag, which implies
/// `--debug`). `capture` is the test seam: a sink built with
/// [`Debug::captured`] records its lines in the returned buffer
/// instead of sending them to the `log` backend, so tests assert on
/// exact lines without a live server or a stderr capture.
#[derive(Debug, Clone)]
pub struct Debug {
    enabled: bool,
    bodies: bool,
    capture: Option<Arc<Mutex<Vec<String>>>>,
}

impl Debug {
    /// A sink with the channel off (the default: every constructor
    /// builds one, and the caller opts in with `with_debug`).
    pub fn disabled() -> Self {
        Debug {
            enabled: false,
            bodies: false,
            capture: None,
        }
    }

    /// A sink with the given channel settings, writing to stderr
    /// through the `log` backend.
    pub fn new(enabled: bool, bodies: bool) -> Self {
        Debug {
            enabled,
            bodies,
            capture: None,
        }
    }

    /// A sink for tests: like [`Debug::new`], but lines are recorded
    /// in the returned buffer instead of written to stderr. The
    /// buffer is shared with the sink, so a test reads it after the
    /// run under test.
    pub fn captured(enabled: bool, bodies: bool) -> (Self, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        (
            Debug {
                enabled,
                bodies,
                capture: Some(Arc::clone(&lines)),
            },
            lines,
        )
    }

    /// True when the channel is on.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// True when bodies print behind the channel (`--debug-body`).
    pub fn bodies_enabled(&self) -> bool {
        self.enabled && self.bodies
    }

    /// Emit one pre-formed line. A no-op when the channel is off.
    /// The line goes to the capture buffer in tests, and through
    /// `log::debug!` to the stderr backend otherwise.
    pub fn emit(&self, line: &str) {
        if !self.enabled {
            return;
        }
        if let Some(capture) = &self.capture {
            if let Ok(mut lines) = capture.lock() {
                lines.push(line.to_string());
            }
            return;
        }
        install();
        log::debug!("{line}");
    }
}

/// The `log` target the backend accepts: this module, the target of
/// the `log::debug!` in [`Debug::emit`]. Anything else — ureq's own
/// `debug!` records included — is foreign to the channel and is
/// dropped, so enabling `--debug` never prints another crate's logs.
const DEBUG_TARGET: &str = module_path!();

/// The bespoke `log` backend: writes each record's plain message to
/// stderr, one line, ignoring write failures. No timestamps, no
/// levels beyond the single channel; the only filter is the target
/// ([`DEBUG_TARGET`]): the sink takes pre-formed lines, and the
/// target check keeps other crates' records out.
struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Debug && metadata.target() == DEBUG_TARGET
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            let stderr = std::io::stderr();
            let mut handle = stderr.lock();
            let _ = writeln!(handle, "{}", record.args());
        }
    }

    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

/// Install the stderr backend once, and cap the `log` max level at
/// `Debug` so the channel's records reach it. Safe to call
/// repeatedly; a logger installed by the host first is left alone.
/// The max level is raised only when `set_logger` actually
/// succeeded: a failed install must not raise the level for a
/// foreign logger, which would let other crates' records through.
/// Callers install only when the channel is enabled (see
/// [`Debug::emit`] and the binary), so a run without `--debug`
/// never touches the global logger at all.
pub fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        if log::set_logger(&LOGGER).is_ok() {
            log::set_max_level(log::LevelFilter::Debug);
        }
    });
}

/// The host of `url`: the authority with any userinfo and any port
/// stripped, brackets stripped from an IPv6 literal. Empty when the
/// URL has no usable host. Only a host is ever printed — never a
/// username, never a value. Borrowed: the host is a slice of the
/// input URL, so no library parse is involved — a borrowed return
/// cannot come out of a normalizing parser. A `://` in the query
/// or fragment is not the scheme delimiter (see
/// `crate::url::after_leading_scheme`).
pub fn url_host(url: &str) -> &str {
    // The `://` counts only when it is the leading scheme
    // delimiter: a query-supplied one belongs to the nested URL,
    // and splitting on it names the nested host instead of no host
    // at all (plusky CR on #1255).
    let Some(after_scheme) = crate::url::after_leading_scheme(url) else {
        return "";
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    // Strip any userinfo first: an `@` in it must not be mistaken
    // for the host separator. The strip is decode-aware, so an
    // encoded userinfo (`user:pass%40host`) strips the same way.
    let without_userinfo = crate::url::sanitize_authority_for_error(authority);
    if let Some(bracketed) = without_userinfo.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((inside, _)) => inside,
            None => "",
        }
    } else {
        without_userinfo.split(':').next().unwrap_or("")
    }
}

/// The same host, normalized through the `url` crate (lowercased,
/// IDNA-canonicalized): the form the instance matching compares
/// against. Owned, because normalization allocates.
///
/// A host is reported only for a URL the API-URL validation accepts
/// (see `crate::auth::split_api_url`): the `url` crate repairs an
/// empty authority, so `https:///api.example.org` would otherwise
/// read as host `api.example.org` while instance validation refuses
/// that spelling — and the debug line would name a host for a URL
/// no API call can use. Anything the validation refuses — a
/// repaired authority, an empty port, a query or fragment, userinfo —
/// reports no host here. A host carrying a control character (the
/// one shape the validation lets through, so a mistyped URL can
/// round-trip into its TOML example) reports no host either: the
/// debug line is terminal output, and a control byte in it is not
/// a host a human can read.
pub fn url_host_normalized(url: &str) -> String {
    let Ok((_, host, _)) = crate::auth::split_api_url(url) else {
        return String::new();
    };
    if host.chars().any(|c| c.is_control()) {
        return String::new();
    }
    host
}

/// True when the value looks like a URL carrying userinfo
/// (`scheme://user...@host...`): a debug line must never print
/// those bytes, whatever flag smuggled them in. An encoded
/// separator (`%40`) counts: the authority is decoded before the
/// check, so an encoded userinfo cannot smuggle its password into
/// the line.
fn has_userinfo(value: &str) -> bool {
    crate::url::url_text_has_userinfo(value)
}

/// One argv value with its credentials masked: a userinfo-bearing
/// URL collapses to `<url>` (the authority itself is the secret
/// carrier), a value whose encoded layers carry a credential
/// masks whole, anything else keeps its shape with credential
/// query values redacted.
fn mask_arg_value(value: &str) -> String {
    if has_userinfo(value) {
        "<url>".to_string()
    } else {
        redact_text(value)
    }
}

/// Argv (without argv[0]) with every secret-valued argument masked,
/// for the debug startup line. A long flag whose name is
/// credential-bearing (`--scm-token`, `--api-key`, `--password`,
/// any future one — the name check is the shared
/// `crate::url::is_credential_name`, not a list of today's flags)
/// masks its value in both the separate and `=` forms; `-A` /
/// `--apiurl` mask whole (a URL can carry userinfo); every other
/// value still passes through [`mask_arg_value`], so a credentialed
/// URL or credential query pair never prints its secret whatever
/// flag or positional carried it. A credential-flag-shaped
/// argument masks its neighbour even after `--`: over-redacting a
/// positional that spells a secret flag is the safe direction.
pub fn mask_argv(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next: Option<&'static str> = None;
    for arg in args {
        if let Some(marker) = mask_next.take() {
            out.push(marker.to_string());
            continue;
        }
        if arg == "--" {
            out.push(arg.clone());
            continue;
        }
        if arg == "-A" || arg == "--apiurl" {
            out.push(arg.clone());
            mask_next = Some("<apiurl>");
            continue;
        }
        if let Some(rest) = arg.strip_prefix("-A")
            && !rest.is_empty()
            && !arg.starts_with("--")
        {
            // Attached short values (`-A<url>`, `-A=<url>`): clap
            // accepts the glued form, so the masker must too.
            out.push("-A <apiurl>".to_string());
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            if name == "apiurl" {
                out.push("--apiurl=<apiurl>".to_string());
                continue;
            }
            if crate::url::is_credential_name(name) || name_is_unresolvable(name) {
                match value {
                    Some(_) => out.push(format!("--{name}=[redacted]")),
                    None => {
                        out.push(arg.clone());
                        mask_next = Some("[redacted]");
                    }
                }
                continue;
            }
            if let Some(value) = value {
                out.push(format!("--{name}={}", mask_arg_value(value)));
                continue;
            }
            out.push(arg.clone());
            continue;
        }
        out.push(mask_arg_value(arg));
    }
    if let Some(marker) = mask_next {
        // A trailing secret flag with no value still masks, so the
        // line never ends on a dangling flag a reader could mistake
        // for a value that printed.
        out.push(marker.to_string());
    }
    // The startup line joins the words with spaces, so a credential
    // split across words (`Bearer` in one, its value in the next)
    // is judged joined, not only word by word.
    let segments: Segments = out
        .iter()
        .map(|arg| residual_segment(&sanitize_sentinel(arg), false))
        .filter(|segment| !segment.text.is_empty())
        .collect();
    let mut budget = segment_budget(out.iter().map(|arg| arg.len()).sum());
    if judge_segments(&segments, &mut budget) {
        return vec![REDACTED.to_string()];
    }
    out
}

/// True when `name` is the `Authorization` header (any case or
/// separator spelling): its value is `scheme credentials`, so the
/// whole rest of the line is the credential, not just the first
/// whitespace-separated token.
fn is_authorization_name(name: &str) -> bool {
    crate::url::normalize_name(name).contains("authorization")
}

/// True when `name` is a cookie header (`Cookie`, `Set-Cookie`,
/// any case or separator spelling): its value is
/// `name=value; name=value`, so every `;`-separated pair on the
/// line is credential-bearing, not just the first.
fn is_cookie_name(name: &str) -> bool {
    crate::url::normalize_name(name).contains("cookie")
}

/// How an unquoted credential value is scanned: one token, the
/// whole line (`Authorization`), or `;`-separated pairs to the
/// end of the line (`Cookie` / `Set-Cookie`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueShape {
    Token,
    Line,
    CookiePairs,
}

fn value_shape(name: &str) -> ValueShape {
    if is_authorization_name(name) {
        ValueShape::Line
    } else if is_cookie_name(name) {
        ValueShape::CookiePairs
    } else {
        ValueShape::Token
    }
}

/// The marker a credential value is replaced with. The name, the
/// quote style, and the surrounding syntax are kept; only the value
/// changes.
const REDACTED: &str = "[redacted]";

/// The length of the entity reference opening `text`
/// (`&foo;`, `&#119;`) and whether it is unknown, or `None`
/// when `text` does not open with one. The five predefined
/// entities and decodable character references are
/// resolvable; anything else is unresolvable.
fn entity_ref_len(text: &str) -> Option<(usize, bool)> {
    let after = text.strip_prefix('&')?;
    let reference_len = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '#' | '.' | '-' | '_'))
        .map(|c| c.len_utf8())
        .sum::<usize>();
    let reference = &after[..reference_len];
    if reference.is_empty() || !after[reference_len..].starts_with(';') {
        return None;
    }
    let resolvable = match reference {
        "amp" | "lt" | "gt" | "apos" | "quot" => true,
        _ => reference
            .strip_prefix('#')
            .and_then(|digits| {
                let value = match digits.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => digits.parse::<u32>().ok(),
                };
                value.and_then(char::from_u32)
            })
            .is_some(),
    };
    Some((1 + reference_len + 1, !resolvable))
}

/// The length of the backslash escape opening `text`
/// (`\uXXXX`, `\u{...}`, `\xXX`), or `None`.
fn escape_len(text: &str) -> Option<usize> {
    let after = text.strip_prefix('\\')?;
    if let Some(rest) = after.strip_prefix('u') {
        if let Some(braced) = rest.strip_prefix('{') {
            let close = braced.find('}')?;
            return Some(3 + close + 1);
        }
        let digits = rest
            .chars()
            .take(4)
            .filter(|c| c.is_ascii_hexdigit())
            .count();
        return (digits == 4).then_some(2 + 4);
    }
    if let Some(rest) = after.strip_prefix('x') {
        let digits = rest
            .chars()
            .take(2)
            .filter(|c| c.is_ascii_hexdigit())
            .count();
        return (digits == 2).then_some(2 + 2);
    }
    None
}

/// Read one name candidate starting at `start`: name
/// characters (`[A-Za-z0-9_.-]`, plus `:` when `allow_colon`
/// for XML qualified names) interleaved with the spellings a
/// name can hide in — entity references, percent-encoding,
/// backslash escapes, and invisible format characters — so
/// the whole spelled name reaches the shared judge
/// (`crate::url::is_credential_name`) instead of the first
/// plain fragment. Returns the index just past the candidate
/// and whether an unknown entity makes it unresolvable.
/// `None` when no name spelling sits at `start`.
fn read_name_candidate(body: &str, start: usize, allow_colon: bool) -> Option<(usize, bool)> {
    read_name_candidate_inner(body, start, allow_colon, false)
}

fn read_name_candidate_inner(
    body: &str,
    start: usize,
    allow_colon: bool,
    join_words: bool,
) -> Option<(usize, bool)> {
    let bytes = body.as_bytes();
    let mut end = start;
    let mut unresolvable = false;
    let mut saw_name_char = false;
    loop {
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric()
                || matches!(bytes[end], b'_' | b'-' | b'.')
                || (allow_colon && bytes[end] == b':'))
        {
            saw_name_char = true;
            end += 1;
        }
        // Fullwidth ASCII reads as the letter it spells.
        if end < bytes.len() {
            let c = body[end..].chars().next().unwrap();
            if ('\u{ff10}'..='\u{ff19}').contains(&c)
                || ('\u{ff21}'..='\u{ff3a}').contains(&c)
                || ('\u{ff41}'..='\u{ff5a}').contains(&c)
            {
                saw_name_char = true;
                end += c.len_utf8();
                continue;
            }
            // A name split by one space or `+` (`pass word`,
            // `pass+word`) is one spelled name in prose.
            if join_words
                && !unresolvable
                && saw_name_char
                && matches!(c, ' ' | '+')
                && body[end + c.len_utf8()..]
                    .chars()
                    .next()
                    .is_some_and(|next| next.is_ascii_alphanumeric())
                && crate::url::is_credential_name(&format!(
                    "{}{}",
                    &body[start..end],
                    body[end + c.len_utf8()..]
                        .chars()
                        .take_while(|next| next.is_ascii_alphanumeric())
                        .collect::<String>()
                ))
            {
                end += c.len_utf8();
                continue;
            }
        }
        if end >= bytes.len() {
            break;
        }
        let rest = &body[end..];
        if bytes[end] == b'&'
            && let Some((len, unknown)) = entity_ref_len(rest)
        {
            unresolvable |= unknown;
            end += len;
            continue;
        }
        if bytes[end] == b'%'
            && rest.len() >= 3
            && rest.as_bytes()[1..3].iter().all(|b| b.is_ascii_hexdigit())
        {
            end += 3;
            continue;
        }
        if bytes[end] == b'\\'
            && let Some(len) = escape_len(rest)
        {
            end += len;
            continue;
        }
        let c = rest.chars().next().unwrap();
        if crate::url::is_name_format_char(c) {
            end += c.len_utf8();
            continue;
        }
        break;
    }
    let _ = saw_name_char;
    if end == start {
        return None;
    }
    Some((end, unresolvable))
}

/// Read a name candidate starting at `start`. Returns the
/// index just past it and the spelled name, or `None` when
/// there is no name spelling at `start`.
fn read_name(body: &str, start: usize) -> Option<(usize, &str)> {
    let (end, _) = read_name_candidate(body, start, false)?;
    Some((end, &body[start..end]))
}

/// The index of the closing `quote` for the quoted string opening
/// at `start`, skipping `\`-escaped characters. `None` when the
/// quote never closes.
fn scan_quoted(body: &str, start: usize, quote: u8) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The value following a credential name at `pos` (just past the
/// name, or just past its closing quote): skip whitespace, expect
/// `=` or `:`, skip whitespace again, then take the value. A
/// quoted value runs to its closing quote (escapes skipped); an
/// unquoted value runs by `shape`: one token, the whole line
/// (`Authorization`), or `;`-separated pairs to the end of the
/// line (`Cookie`). Returns the value's
/// byte range, with the end at the closing quote for a quoted
/// value. `None` when there is no assignment here, when the value
/// is a structured `[`/`{` value, or when it is empty — those copy
/// through unchanged.
fn assignment_value(body: &str, pos: usize, shape: ValueShape) -> Option<(usize, usize)> {
    let bytes = body.as_bytes();
    // Skip whitespace, reporting whether a newline was crossed
    // and whether the value line is indented after it. A line
    // or cookie-pairs value split across lines (a JSON pair, a
    // folded header) still redacts, but an empty value must
    // not take the whole next line as its own: after a crossed
    // newline only a quoted value or an indented continuation
    // counts as this assignment's value.
    let skip_ws = |mut i: usize| {
        let mut crossed_newline = false;
        let mut indented = false;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            if bytes[i] == b'\n' || bytes[i] == b'\r' {
                crossed_newline = true;
                indented = false;
            } else if crossed_newline {
                indented = true;
            }
            i += 1;
        }
        (i, crossed_newline, indented)
    };
    let (mut i, _, _) = skip_ws(pos);
    if i >= bytes.len() || (bytes[i] != b'=' && bytes[i] != b':') {
        return None;
    }
    let (next, crossed_newline, indented) = skip_ws(i + 1);
    i = next;
    if i >= bytes.len() {
        return None;
    }
    if shape != ValueShape::Token
        && crossed_newline
        && !indented
        && bytes[i] != b'"'
        && bytes[i] != b'\''
    {
        return None;
    }
    if bytes[i] == b'"' || bytes[i] == b'\'' {
        let close = scan_quoted(body, i, bytes[i])?;
        if shape == ValueShape::CookiePairs {
            // Pairs can follow a quoted first value
            // (`Cookie: "a=1"; id=...`): they are part of the
            // same header value, to the end of the line.
            let mut end = close + 1;
            while end < bytes.len() && bytes[end] != b'\n' && bytes[end] != b'\r' {
                end += 1;
            }
            while end > close + 1
                && (bytes[end - 1].is_ascii_whitespace() || bytes[end - 1] == b';')
            {
                end -= 1;
            }
            if end > close + 1 {
                return Some((i, end));
            }
        }
        if close == i + 1 {
            return None;
        }
        return Some((i + 1, close));
    }
    if bytes[i] == b'[' || bytes[i] == b'{' {
        return None;
    }
    let start = i;
    // A token value ends at whitespace, `;`, or a structural
    // delimiter; a line value (`Authorization`) runs to the
    // line end but stops at structural delimiters. Cookie
    // pairs run to the line end with no structural stop:
    // quotes, `&`, `,`, and friends are valid cookie-octets
    // inside a pair value, and stopping at one would leave
    // the pairs after it in the preview. Same-line content
    // after the pairs is over-redacted, the safe direction.
    while i < bytes.len()
        && !(match shape {
            ValueShape::Token => {
                bytes[i].is_ascii_whitespace()
                    || matches!(
                        bytes[i],
                        b';' | b',' | b'<' | b'>' | b'}' | b']' | b'"' | b'\'' | b'&'
                    )
            }
            ValueShape::Line => {
                matches!(
                    bytes[i],
                    b'\n' | b'\r' | b',' | b'<' | b'>' | b'}' | b']' | b'"' | b'\'' | b'&'
                )
            }
            ValueShape::CookiePairs => bytes[i] == b'\n' || bytes[i] == b'\r',
        })
    {
        i += 1;
    }
    // Trailing whitespace or a trailing `;` is syntax after the
    // value, not part of it.
    while i > start && (bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b';') {
        i -= 1;
    }
    if i == start {
        return None;
    }
    Some((start, i))
}

/// The end of the structured value opening at `body[start]`
/// (`[` or `{`): just past its matching close, with quoted
/// strings skipped whole, or the end of the body when it never
/// closes. Bracket kinds are not matched against each other —
/// a mismatched close still ends the value.
fn structured_value_end(body: &str, start: usize) -> usize {
    let bytes = body.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = scan_quoted(body, i, bytes[i]).map_or(bytes.len(), |close| close + 1);
                continue;
            }
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// The masked range of the credential element opening at
/// `body[i]` (`<name>text</name>`, with an optional namespace
/// prefix and any attributes, or `<tag name="credential">`
/// where the `name` attribute carries the credential name —
/// the shape OBS token responses use:
/// `<data name="token">SECRET</data>`): from just past the tag
/// name, so attribute values mask with the content, to the
/// matching close tag (nested markup included) or the end of
/// the body. An element or attribute name an unknown entity
/// makes unresolvable, and a malformed tag on a credential
/// element — an unquoted or valueless attribute, an
/// unterminated quote — mask the same range. `None` when the
/// tag at `i` is not a credential element: a non-credential
/// name with no credential `name` attribute, a closing tag,
/// or a self-closing tag carrying no attributes.
fn credential_element_text(body: &str, i: usize) -> Option<(usize, usize)> {
    let bytes = body.as_bytes();
    let (mut pos, unresolvable) = read_unresolvable_name(body, i + 1, true)?;
    let full_name = &body[i + 1..pos];
    let name = full_name.rsplit(':').next().unwrap_or(full_name);
    if unresolvable {
        // An element name an unknown entity makes unresolvable
        // fails closed: the tag remainder and content mask,
        // unless the tag is self-closing and carries nothing.
        let mut probe = pos;
        while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
            probe += 1;
        }
        if probe + 1 < bytes.len() && bytes[probe] == b'/' && bytes[probe + 1] == b'>' {
            return None;
        }
        return malformed_credential_range(body, pos, full_name, true);
    }
    let tag_name_end = pos;
    let tag_is_credential = crate::url::is_credential_name(name);
    let mut named_credential = false;
    let mut saw_attribute = false;
    loop {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            return malformed_credential_range(
                body,
                tag_name_end,
                full_name,
                tag_is_credential || named_credential,
            );
        }
        if bytes[pos] == b'>' {
            if !tag_is_credential && !named_credential {
                return None;
            }
            // The attributes on a credential element are part
            // of it: a value carried there masks with the
            // content, from just past the tag name.
            let content_end = element_content_end(body, pos + 1, full_name);
            return Some((tag_name_end, content_end));
        }
        if bytes[pos] == b'/' {
            // A self-closing tag has no content, but a
            // credential element's attributes still mask; a
            // stray `/` is a malformed tag.
            if pos + 1 < bytes.len() && bytes[pos + 1] == b'>' {
                if (tag_is_credential || named_credential) && saw_attribute {
                    return Some((tag_name_end, pos + 2));
                }
                return None;
            }
            return malformed_credential_range(
                body,
                tag_name_end,
                full_name,
                tag_is_credential || named_credential,
            );
        }
        let Some((attr_end, attr_unresolvable)) = read_unresolvable_name(body, pos, true) else {
            return malformed_credential_range(
                body,
                tag_name_end,
                full_name,
                tag_is_credential || named_credential,
            );
        };
        if attr_unresolvable {
            // An attribute name an unknown entity makes
            // unresolvable fails closed the same way: its value
            // sits in the tag remainder the range masks.
            return malformed_credential_range(body, tag_name_end, full_name, true);
        }
        let attr_name = body[pos..attr_end]
            .rsplit(':')
            .next()
            .unwrap_or(&body[pos..attr_end]);
        saw_attribute = true;
        pos = attr_end;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return malformed_credential_range(
                body,
                tag_name_end,
                full_name,
                tag_is_credential || named_credential,
            );
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
            return malformed_credential_range(
                body,
                tag_name_end,
                full_name,
                tag_is_credential || named_credential,
            );
        }
        let Some(close) = scan_quoted(body, pos, bytes[pos]) else {
            return malformed_credential_range(
                body,
                tag_name_end,
                full_name,
                tag_is_credential || named_credential,
            );
        };
        if crate::url::normalize_name(attr_name) == "name"
            && decoded_name_is_credential(&body[pos + 1..close])
        {
            named_credential = true;
        }
        pos = close + 1;
    }
}

/// Whether a `name` attribute value names a credential, with
/// entity spellings decoded. A value carrying an unknown
/// reference is unresolvable — the reference stands for
/// whatever its (redacted) declaration held, a middle letter
/// of `token` included — so it fails closed as a credential
/// name instead of being read as nothing or a space.
fn decoded_name_is_credential(value: &str) -> bool {
    let decoded = decode_entities(value);
    decoded.contains(UNKNOWN_ENTITY) || crate::url::is_credential_name(&decoded)
}

/// The masked range for a malformed tag on a credential
/// element: from just past the tag name to the matching close
/// or EOF. The raw tag remainder is also checked for a
/// credential `name` attribute the attribute walk never
/// reached. `None` when the element is not credential-bearing.
fn malformed_credential_range(
    body: &str,
    tag_name_end: usize,
    full_name: &str,
    credential_known: bool,
) -> Option<(usize, usize)> {
    if credential_known || raw_name_attr_is_credential(body, tag_name_end) {
        let content_end = element_content_end(body, tag_name_end, full_name);
        if content_end > tag_name_end {
            return Some((tag_name_end, content_end));
        }
    }
    None
}

/// Whether the raw tag remainder at `from` (up to the next `>`
/// or the end of the body) carries a `name` attribute whose
/// value is a credential name, in quoted (entity spellings
/// decoded) or unquoted form. Used when the attribute walk
/// stops at a malformation before reaching it.
fn raw_name_attr_is_credential(body: &str, from: usize) -> bool {
    let bytes = body.as_bytes();
    let tag_end = body[from..]
        .find('>')
        .map_or(bytes.len(), |offset| from + offset);
    let mut pos = from;
    while pos < tag_end {
        let Some((name_end, attr_name)) = read_name(body, pos) else {
            pos += 1;
            continue;
        };
        pos = name_end;
        if crate::url::normalize_name(attr_name) != "name" {
            continue;
        }
        let mut value_pos = pos;
        while value_pos < tag_end && bytes[value_pos].is_ascii_whitespace() {
            value_pos += 1;
        }
        if value_pos >= tag_end || bytes[value_pos] != b'=' {
            continue;
        }
        value_pos += 1;
        while value_pos < tag_end && bytes[value_pos].is_ascii_whitespace() {
            value_pos += 1;
        }
        if value_pos >= tag_end {
            return false;
        }
        if bytes[value_pos] == b'"' || bytes[value_pos] == b'\'' {
            let Some(close) = scan_quoted(body, value_pos, bytes[value_pos]) else {
                return false;
            };
            if decoded_name_is_credential(&body[value_pos + 1..close.min(tag_end)]) {
                return true;
            }
            pos = close + 1;
        } else if let Some((value_end, unresolvable)) =
            read_unresolvable_name(body, value_pos, false)
        {
            if unresolvable || crate::url::is_credential_name(&body[value_pos..value_end]) {
                return true;
            }
            pos = value_end;
        }
    }
    false
}

/// The end of an element's content starting at `from`: the
/// matching `</full_name>` close, counting nested elements of
/// the same name and skipping CDATA sections and comments, or
/// the end of the body when the element never closes — open
/// credential content masks through EOF.
fn element_content_end(body: &str, from: usize, full_name: &str) -> usize {
    let bytes = body.as_bytes();
    let mut depth = 1usize;
    let mut pos = from;
    while pos < bytes.len() {
        let Some(offset) = body[pos..].find('<') else {
            return bytes.len();
        };
        let lt = pos + offset;
        let rest = &body[lt..];
        if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            pos = cdata
                .find("]]>")
                .map_or(bytes.len(), |close| lt + "<![CDATA[".len() + close + 3);
            continue;
        }
        if let Some(comment) = rest.strip_prefix("<!--") {
            pos = comment
                .find("-->")
                .map_or(bytes.len(), |close| lt + "<!--".len() + close + 3);
            continue;
        }
        let (closing, name_start) = if rest.starts_with("</") {
            (true, lt + 2)
        } else {
            (false, lt + 1)
        };
        if body[name_start..].starts_with(full_name) {
            let after = name_start + full_name.len();
            let boundary = after >= bytes.len()
                || bytes[after].is_ascii_whitespace()
                || matches!(bytes[after], b'>' | b'/');
            if boundary {
                if closing {
                    depth -= 1;
                    if depth == 0 {
                        return lt;
                    }
                } else if !(after + 1 < bytes.len()
                    && bytes[after] == b'/'
                    && bytes[after + 1] == b'>')
                {
                    depth += 1;
                }
            }
        }
        pos = lt + 1;
    }
    bytes.len()
}

/// The value of a credential assignment whose value is
/// structured (`[`/`{`, to its matching close) or a quoted
/// string that never closes (to the end of the body): a
/// truncated credential value in a body no parser claims is
/// still a credential, so it masks whole instead of copying
/// through. `pos` is just past the credential name.
fn truncated_assignment_value(body: &str, pos: usize) -> Option<(usize, usize)> {
    let bytes = body.as_bytes();
    let mut i = pos;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || (bytes[i] != b'=' && bytes[i] != b':') {
        return None;
    }
    i += 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b'[' || bytes[i] == b'{' {
        return Some((i, structured_value_end(body, i)));
    }
    if (bytes[i] == b'"' || bytes[i] == b'\'')
        && scan_quoted(body, i, bytes[i]).is_none()
        && i + 1 < bytes.len()
    {
        return Some((i + 1, bytes.len()));
    }
    None
}

/// Try to redact a quoted credential name starting at `body[i]`
/// (the opening quote): when the quoted text is a credential name
/// followed by an assignment, return the value's byte range, with
/// the end at the closing quote for a quoted value. `None` when this
/// is not a credential assignment.
fn try_redact_quoted_name(body: &str, i: usize, quote: u8) -> Option<(usize, usize)> {
    let close = scan_quoted(body, i, quote)?;
    let name = &body[i + 1..close];
    let unresolvable = name_is_unresolvable(name);
    if !unresolvable && !crate::url::is_credential_name(name) {
        return None;
    }
    // An unresolvable name's value shape is unknown too, so
    // the whole line masks rather than one token of it.
    let shape = if unresolvable {
        ValueShape::Line
    } else {
        value_shape(name)
    };
    assignment_value(body, close + 1, shape).or_else(|| truncated_assignment_value(body, close + 1))
}

/// Redact credential shapes that carry no name next to them: an
/// auth scheme's credential (`Bearer <value>`, `Basic <value>`,
/// `Token <value>`), a known token prefix (`ghp_`, `github_pat_`,
/// `glpat-`, `xox*-`, `AKIA`, `AIza`, `sk-`) with a value long
/// enough to be a credential rather than a word, and a PEM private
/// key block's body. Prose naming the concepts (`the bearer token
/// expired`) passes through: the scheme form needs a value of at
/// least eight credential characters, the prefixes a long tail.
pub(crate) fn redact_credential_shapes(text: &str) -> String {
    redact_credential_shapes_inner(text, true)
}

/// The credential shapes with or without the auth-scheme form.
/// Reversed segment judging reads without the scheme: a scheme
/// split across segments is judged by
/// [`reverse_scheme_split`], while gluing or spacing reversed
/// benign words after a scheme word (`token expired` +
/// neighbours) would invent a scheme value no segment carried.
fn redact_credential_shapes_inner(text: &str, scheme: bool) -> String {
    let text = redact_pem_blocks(text);
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        // A spelled token is judged at its first character
        // only: a start inside it (after a letter, a format
        // character, or an entity tail) is the same token,
        // and re-judging every interior start is quadratic
        // on a long spelled word.
        let at_token_start = text[..i].chars().next_back().is_none_or(|prev| {
            !(prev.is_ascii_alphanumeric()
                || matches!(prev, '_' | '-' | ';')
                || crate::url::is_name_format_char(prev))
        });
        if at_token_start
            && (bytes[i].is_ascii_alphabetic()
                || matches!(bytes[i], b'&' | b'%' | b'\\')
                || ('\u{ff21}'..='\u{ff5a}').contains(&text[i..].chars().next().unwrap())
                || crate::url::is_name_format_char(text[i..].chars().next().unwrap()))
            && let Some(end) = credential_shape_end(&text, i)
        {
            out.push_str(REDACTED);
            i = end;
            continue;
        }
        // An auth scheme keeps its name; only the credential goes.
        if scheme
            && at_token_start
            && (bytes[i].is_ascii_alphabetic()
                || matches!(bytes[i], b'&' | b'%' | b'\\')
                || ('\u{ff21}'..='\u{ff5a}').contains(&text[i..].chars().next().unwrap())
                || crate::url::is_name_format_char(text[i..].chars().next().unwrap()))
            && let Some((scheme_end, value_end)) = auth_scheme_value(&text, i)
        {
            out.push_str(&text[i..scheme_end]);
            out.push(' ');
            out.push_str(REDACTED);
            i = value_end;
            continue;
        }
        let len = text[i..].chars().next().unwrap().len_utf8();
        out.push_str(&text[i..i + len]);
        i += len;
    }
    out
}

fn is_credential_value_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

/// The end of the spelled token at `start`: credential
/// bytes interleaved with entity references, percent
/// encoding, escapes, and invisible format characters, so a
/// prefix or value spelled through them is one token.
fn spelled_token_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = start;
    loop {
        while end < bytes.len() && is_credential_value_byte(bytes[end]) {
            end += 1;
        }
        if end >= bytes.len() {
            break;
        }
        let rest = &text[end..];
        if bytes[end] == b'&'
            && let Some((len, _)) = entity_ref_len(rest)
        {
            end += len;
            continue;
        }
        if bytes[end] == b'%'
            && rest.len() >= 3
            && rest.as_bytes()[1..3].iter().all(|b| b.is_ascii_hexdigit())
        {
            end += 3;
            continue;
        }
        if bytes[end] == b'\\'
            && let Some(len) = escape_len(rest)
        {
            end += len;
            continue;
        }
        let c = rest.chars().next().unwrap();
        if crate::url::is_name_format_char(c) || ('\u{ff01}'..='\u{ff5e}').contains(&c) {
            end += c.len_utf8();
            continue;
        }
        break;
    }
    end
}

/// A spelled token read as itself: spelling layers peeled
/// and invisible format characters dropped.
fn spelled_token(text: &str) -> String {
    crate::url::decode_name_spelling(text)
        .chars()
        .filter(|c| !crate::url::is_name_format_char(*c))
        .map(|c| match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            other => other,
        })
        .collect()
}

/// The end of a known-prefix credential starting at `start`,
/// when the tail is long enough to be a credential. The
/// prefix is judged spelled (`gh&#112;_...`,
/// `gh\u{200b}p_...` read as `ghp_...`).
fn credential_shape_end(text: &str, start: usize) -> Option<usize> {
    let end = spelled_token_end(text, start);
    if end == start {
        return None;
    }
    let token = spelled_token(&text[start..end]);
    // (prefix, minimum tail length after the prefix)
    const PREFIXES: &[(&str, usize)] = &[
        ("github_pat_", 20),
        ("ghp_", 20),
        ("gho_", 20),
        ("ghu_", 20),
        ("ghs_", 20),
        ("ghr_", 20),
        ("glpat-", 15),
        ("xoxb-", 10),
        ("xoxp-", 10),
        ("xoxa-", 10),
        ("xoxr-", 10),
        ("xoxs-", 10),
        ("AIza", 30),
        ("sk-", 20),
    ];
    for (prefix, min_tail) in PREFIXES {
        if let Some(tail) = token.strip_prefix(prefix) {
            let tail_len = tail
                .bytes()
                .take_while(|b| is_credential_value_byte(*b))
                .count();
            if tail_len >= *min_tail {
                return Some(end);
            }
            return None;
        }
    }
    // An AWS access key id: `AKIA` plus sixteen upper-case/digit
    // characters, exactly.
    if let Some(tail) = token.strip_prefix("AKIA") {
        let tail_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            .count();
        if tail_len >= 16 {
            return Some(end);
        }
    }
    None
}

/// An auth scheme at `start` (`Bearer`, `Basic`, `Token`,
/// any case or spelling — entity, escape, percent, or
/// zero-width split) followed by its credential: returns
/// the scheme's end and the credential's end. The separator
/// is whitespace (any Unicode space), `:` or `=`, with an
/// optional closing quote on a quoted scheme word; the
/// credential is at least eight credential characters, so
/// prose (`bearer <redacted> expired`) is not a shape.
fn auth_scheme_value(text: &str, start: usize) -> Option<(usize, usize)> {
    let (candidate_end, _) = read_name_candidate(text, start, false)?;
    // A format character or compound separator glued to the
    // value (`Bearer\u{200b}value`, `Bearer-value`) is part
    // of the candidate run; the scheme word ends there.
    let scheme_end = text[start..candidate_end]
        .char_indices()
        .find(|(_, c)| {
            crate::url::is_name_format_char(*c)
                || matches!(c, '-' | '_' | '.' | '/' | ',' | ';' | '|')
        })
        .map_or(candidate_end, |(offset, _)| {
            // Only split when the head alone is a scheme word;
            // a spelled scheme (`bear-er`) stays whole.
            let head = &text[start..start + offset];
            if matches!(
                crate::url::normalize_name(head).as_str(),
                "bearer" | "basic" | "token" | "digest" | "negotiate" | "apikey"
            ) {
                start + offset
            } else {
                candidate_end
            }
        });
    let scheme = crate::url::normalize_name(&text[start..scheme_end]);
    if !matches!(
        scheme.as_str(),
        "bearer" | "basic" | "token" | "digest" | "negotiate" | "apikey"
    ) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut i = scheme_end;
    // A quoted scheme word keeps its closing quote as syntax.
    if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
        i += 1;
    }
    let mut saw_separator = false;
    while i < bytes.len() {
        let c = text[i..].chars().next().unwrap();
        if c.is_whitespace() || crate::url::is_name_format_char(c) {
            saw_separator = true;
            i += c.len_utf8();
        } else if matches!(c, ':' | '=' | '-' | '_' | '.' | '/' | ',' | ';' | '|') {
            saw_separator = true;
            i += 1;
        } else {
            break;
        }
    }
    if !saw_separator {
        return None;
    }
    if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
        i += 1;
    }
    let value_end = spelled_token_end(text, i);
    let value = spelled_token(&text[i..value_end]);
    let value_len = value
        .bytes()
        .take_while(|b| is_credential_value_byte(*b))
        .count();
    (value_len >= 8).then_some((scheme_end, value_end))
}

/// A PEM private-key block keeps its BEGIN/END markers; the key
/// material between them redacts.
fn redact_pem_blocks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let Some(begin) = rest.find("-----BEGIN ") else {
            out.push_str(rest);
            return out;
        };
        let after_begin = &rest[begin..];
        let Some(marker_end) = after_begin.find("PRIVATE KEY-----") else {
            out.push_str(rest);
            return out;
        };
        let body_start = begin + marker_end + "PRIVATE KEY-----".len();
        let Some(end_rel) = rest[body_start..].find("-----END ") else {
            // A truncated block still carries key material:
            // redact to the end of the text.
            out.push_str(&rest[..body_start]);
            out.push_str(REDACTED);
            return out;
        };
        let end_start = body_start + end_rel;
        out.push_str(&rest[..body_start]);
        out.push_str(REDACTED);
        rest = &rest[end_start..];
    }
}

/// One encoding layer peeled: form `+` spacing, percent-decoding,
/// then XML entity decoding. Callers peel at most
/// `crate::url::MAX_ENCODED_LAYERS` layers and fail closed past
/// the cap, so a nested encoding costs bounded scans.
fn decode_layer(text: &str) -> String {
    let percent = crate::url::percent_decode(&text.replace('+', " "));
    match quick_xml::escape::unescape(&percent) {
        Ok(unescaped) => unescaped.into_owned(),
        Err(_) => percent,
    }
}

/// The name scan, URL redaction, and credential-shape redaction
/// together: the full check a decoded value gets, so an encoded
/// credential is judged by the same rules as a literal one.
fn redact_plain_text(text: &str, scheme: bool) -> String {
    redact_credential_shapes_inner(
        &crate::url::redact_credentials_in_text(&redact_body_scan_plain(text)),
        scheme,
    )
}

/// The same checks over the full scan, encoded tokens included:
/// the candidate form of a character-data span.
fn redact_text(text: &str) -> String {
    redact_credential_shapes(&crate::url::redact_credentials_in_text(&redact_body_scan(
        text,
    )))
}

/// True when an encoded layer of `value` carries a credential the
/// plain checks redact: a percent- or entity-encoded URL, auth
/// scheme, token prefix, or assignment is recoverable from the
/// encoded spelling, so the encoded form is a credential too.
/// Layers peel up to the cap, so a doubly encoded value counts
/// the same as a singly encoded one; a value still peelable past
/// the cap is not proven benign and counts as a credential.
fn encoded_layers_carry_credential(value: &str) -> bool {
    encoded_layers_carry_credential_inner(value, true)
}

fn encoded_layers_carry_credential_inner(value: &str, scheme: bool) -> bool {
    if !value.contains(['%', '&', '+']) {
        return false;
    }
    let mut current = value.to_string();
    for _ in 0..crate::url::MAX_ENCODED_LAYERS {
        if unresolvable_name_carries_credential(&current) {
            return true;
        }
        let decoded = decode_layer(&current);
        if decoded == current {
            return false;
        }
        if redact_plain_text(&decoded, scheme) != decoded
            || unresolvable_name_carries_credential(&decoded)
        {
            return true;
        }
        current = decoded;
    }
    decode_layer(&current) != current
}

/// True when `value` itself, or any encoded layer of it, carries
/// a credential.
fn value_carries_credential(value: &str) -> bool {
    value_carries_credential_inner(value, true)
}

fn value_carries_credential_inner(value: &str, scheme: bool) -> bool {
    redact_plain_text(value, scheme) != value
        || unresolvable_name_carries_credential(value)
        || encoded_layers_carry_credential_inner(value, scheme)
}

/// True when `name` is credential-bearing after peeling its
/// encoding layers, so a doubly encoded form name counts the same
/// as a singly encoded one. A name still peelable past the layer
/// cap counts as credential-bearing.
fn encoded_name_is_credential(name: &str) -> bool {
    let mut current = name.to_string();
    for _ in 0..crate::url::MAX_ENCODED_LAYERS {
        if crate::url::is_credential_name(&current) || name_is_unresolvable(&current) {
            return true;
        }
        let decoded = decode_layer(&current);
        if decoded == current {
            return false;
        }
        current = decoded;
    }
    crate::url::is_credential_name(&current)
        || name_is_unresolvable(&current)
        || decode_layer(&current) != current
}

/// The text segments of one structured value — an XML element's
/// character data, attribute values, and child elements; a JSON
/// object's keys and values; argv words — after each segment's own
/// redaction. A credential split across segments is one value to a
/// reader, so the segments are also judged joined
/// ([`judge_segments`]).
type Segments = Vec<Segment>;

/// One residual segment: its text, and whether it is direct
/// character data of the frame being judged (a continuation of a
/// partial value can only follow direct text; a child element's
/// text is a separate field).
#[derive(Clone)]
struct Segment {
    text: std::rc::Rc<str>,
    direct: bool,
    /// A name-position segment (a JSON key, a tag name): its
    /// text names a field rather than carrying a value, which
    /// reversed scheme judging must not read as the value.
    name: bool,
}

/// The placeholder for an unknown XML entity reference in decoded
/// text: its DOCTYPE is redacted, so the reference stands for
/// whatever the declaration held. The nothing and space readings
/// are judged, and a name or prefix the reference makes
/// unresolvable fails closed
/// ([`unresolvable_name_carries_credential`]). Literal text
/// carrying the character is mapped away from it
/// ([`sanitize_sentinel`]) before decoding, so only a real
/// reference produces it.
const UNKNOWN_ENTITY: char = '\u{E000}';

fn sanitize_sentinel(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains([UNKNOWN_ENTITY, REDACTED_BARRIER]) {
        std::borrow::Cow::Owned(
            text.replace(UNKNOWN_ENTITY, "\u{E001}")
                .replace(REDACTED_BARRIER, "\u{E003}"),
        )
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// Read a name candidate starting at `start` (see
/// [`read_name_candidate`]).
fn read_unresolvable_name(body: &str, start: usize, allow_colon: bool) -> Option<(usize, bool)> {
    read_name_candidate(body, start, allow_colon)
}

/// `text` with unknown entity references normalized to
/// [`UNKNOWN_ENTITY`]: decoded segment text already carries the
/// placeholder and stands as it is, raw text decodes through
/// [`decode_entities`] so a known reference resolves and only
/// an unknown one becomes the placeholder.
fn normalize_unknown_entities(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains(UNKNOWN_ENTITY) || !text.contains('&') {
        std::borrow::Cow::Borrowed(text)
    } else {
        std::borrow::Cow::Owned(decode_entities(text))
    }
}

/// True when `name`, in a name position (a `name` attribute
/// value, a JSON key, a flag, an element or attribute name),
/// carries an unknown entity reference: the name is
/// unresolvable — the reference could stand for a middle
/// letter of `token` or for the whole name — so the position
/// fails closed as credential-bearing.
fn name_is_unresolvable(name: &str) -> bool {
    normalize_unknown_entities(name).contains(UNKNOWN_ENTITY)
}

/// True when `text` carries a credential under a name or prefix
/// an unknown entity makes unresolvable, in any position the
/// resolvable spellings are judged: an assignment
/// (`tok&foo;n=value`), a scheme word before its value
/// (`Bear&foo;r value`), or a long token whose prefix cannot
/// be resolved (`gh&foo;_value...`, at the shortest known
/// prefix-plus-tail length). The reference is never expanded;
/// the unresolvable spelling itself fails closed.
fn unresolvable_name_carries_credential(text: &str) -> bool {
    let normalized = normalize_unknown_entities(text);
    if !normalized.contains(UNKNOWN_ENTITY) {
        return false;
    }
    let bytes = normalized.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // One word run: name characters and unknown references.
        let start = i;
        let mut unresolvable = false;
        let mut letters = 0usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphanumeric() {
                letters += 1;
                i += 1;
            } else if matches!(bytes[i], b'_' | b'-' | b'.') {
                i += 1;
            } else if normalized[i..].starts_with(UNKNOWN_ENTITY) {
                unresolvable = true;
                i += UNKNOWN_ENTITY.len_utf8();
            } else {
                break;
            }
        }
        if i == start {
            i += normalized[i..].chars().next().map_or(1, |c| c.len_utf8());
            continue;
        }
        if !unresolvable {
            continue;
        }
        // A long token with an unresolvable prefix.
        let run_chars = normalized[start..i].chars().count();
        if run_chars >= 15 && letters >= 3 {
            return true;
        }
        // An assignment under the unresolvable name, with an
        // optional closing quote between name and separator.
        let mut pos = i;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }
        if pos < bytes.len() && matches!(bytes[pos], b'=' | b':') {
            let mut value = pos + 1;
            while value < bytes.len() && bytes[value].is_ascii_whitespace() {
                value += 1;
            }
            if value < bytes.len() && !matches!(bytes[value], b',' | b'}' | b']' | b'>' | b';') {
                return true;
            }
        }
        // A scheme word before its value: whitespace, then a
        // value token long enough to be a credential.
        let mut pos = i;
        if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
            pos += 1;
        }
        if pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
                pos += 1;
            }
            let value_start = pos;
            while pos < bytes.len() && is_credential_value_byte(bytes[pos]) {
                pos += 1;
            }
            if pos - value_start >= 8 {
                return true;
            }
        }
    }
    false
}

/// The placeholder for an already redacted value in a residual
/// segment, judged both as a delimiter and as value characters:
/// a partial value redacted in one segment (`Authorization:
/// Bearer` before a comment) continues into the next segment, so
/// the delimiter reading alone would miss the continuation.
const REDACTED_BARRIER: char = '\u{E002}';

/// One segment's residual text for joined judging: an already
/// redacted value becomes a barrier placeholder, while a PEM
/// block keeps its markers so a key body split into the next
/// segment still reads as one block. Literal text is sanitized by
/// the caller; decoded XML text carries [`UNKNOWN_ENTITY`] for a
/// real reference and keeps it.
fn residual_segment(text: &str, direct: bool) -> Segment {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let Some(begin) = rest.find("-----BEGIN ") else {
            out.push_str(&rest.replace(REDACTED, &REDACTED_BARRIER.to_string()));
            break;
        };
        let after_begin = &rest[begin..];
        let Some(marker_end) = after_begin.find("PRIVATE KEY-----") else {
            out.push_str(&rest.replace(REDACTED, &REDACTED_BARRIER.to_string()));
            break;
        };
        out.push_str(&rest[..begin].replace(REDACTED, &REDACTED_BARRIER.to_string()));
        let body_start = begin + marker_end + "PRIVATE KEY-----".len();
        let pem_end = rest[body_start..]
            .find("-----END ")
            .and_then(|end_rel| {
                let end_start = body_start + end_rel;
                rest[end_start + "-----END ".len()..]
                    .find("-----")
                    .map(|close_rel| end_start + "-----END ".len() + close_rel + "-----".len())
            })
            .unwrap_or(rest.len());
        out.push_str(&rest[begin..pem_end]);
        rest = &rest[pem_end..];
    }
    Segment {
        text: std::rc::Rc::from(out.as_str()),
        direct,
        name: false,
    }
}

/// The joined-judging work budget for a body of `len` bytes:
/// judging every nesting level's segments costs a multiple of the
/// body length, and past the budget the value fails closed
/// instead of costing quadratic scans on crafted nesting.
fn segment_budget(len: usize) -> usize {
    len.saturating_mul(32).saturating_add(4096)
}

/// True when the segments joined carry a credential no segment
/// carried alone, in document order or reversed: a value
/// segment preceding its scheme or name segment leaks piece by
/// piece the same way, and the preview shows both pieces
/// either way. Both readings of a segment boundary are judged
/// — glued (`tok` + `en=...`) and spaced (`Bearer` + value) —
/// and both readings of an unknown entity, with an
/// unresolvable name or prefix failing closed. A single
/// segment was already judged alone, except one carrying an
/// unknown entity, whose readings only the joined check sees.
fn judge_segments(segments: &[Segment], budget: &mut usize) -> bool {
    if segments.is_empty() {
        return false;
    }
    let has_unknown_entity = segments
        .iter()
        .any(|segment| segment.text.contains(UNKNOWN_ENTITY));
    if segments.len() < 2 && !has_unknown_entity {
        return false;
    }
    let has_barrier = segments
        .iter()
        .any(|segment| segment.text.contains(REDACTED_BARRIER));
    let total: usize = segments.iter().map(|segment| segment.text.len()).sum();
    let readings = if segments.len() > 1 { 4 } else { 1 };
    let variants = readings * if has_unknown_entity { 2 } else { 1 };
    let charge = total.saturating_mul(variants);
    if charge > *budget {
        *budget = 0;
        return true;
    }
    *budget -= charge;
    if judge_segment_sequence(segments, has_unknown_entity, has_barrier, false) {
        return true;
    }
    if segments.len() > 1 {
        if reverse_scheme_split(segments) {
            return true;
        }
        let reversed: Segments = segments.iter().rev().cloned().collect();
        return judge_segment_sequence(&reversed, has_unknown_entity, has_barrier, true);
    }
    false
}

/// One segment sequence judged joined: the barrier-continuation
/// pairs and the glued and spaced readings.
fn judge_segment_sequence(
    segments: &[Segment],
    has_unknown_entity: bool,
    has_barrier: bool,
    reversed: bool,
) -> bool {
    // A partial value redacted at the end of a segment
    // continues into the next segment when that segment opens
    // with a bare value token: the continuation is part of the
    // credential, whatever it spells. Direct text continuing
    // into a child element's separate field is the exception.
    for pair in segments.windows(2) {
        let (head, next) = (&pair[0], &pair[1]);
        let head_text = head.text.trim_end();
        if (head.direct && !next.direct)
            || !head_text.ends_with(REDACTED_BARRIER)
            || head_text.trim() == REDACTED_BARRIER.to_string()
        {
            continue;
        }
        let token = next.text.split_whitespace().next().unwrap_or("");
        // A non-direct head (an argv word, a JSON string, an
        // attribute value) continues only into a value-shaped
        // token: a plain lowercase word beside a secret flag
        // is the next subcommand, not the value's continuation.
        let value_shaped = head.direct
            || token.bytes().any(|byte| {
                byte.is_ascii_digit()
                    || byte.is_ascii_uppercase()
                    || matches!(byte, b'_' | b'+' | b'/' | b'.')
            });
        if value_shaped
            && !token.is_empty()
            && token
                .bytes()
                .all(|byte| is_credential_value_byte(byte) && byte != b'=')
        {
            return true;
        }
    }
    let glued: String = segments.iter().map(|segment| &*segment.text).collect();
    let mut readings = vec![glued];
    if segments.len() > 1 {
        readings.push(
            segments
                .iter()
                .map(|segment| &*segment.text)
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    for reading in readings {
        let barrier_readings: Vec<String> = if has_barrier {
            vec![reading.replace(REDACTED_BARRIER, ";")]
        } else {
            vec![reading]
        };
        // Reversed readings judge without the auth-scheme
        // form: gluing or spacing reversed benign words after
        // a scheme word (`token expired`, a `token` key before
        // a `password` key) would invent a scheme value no
        // segment carried. A genuine reverse scheme split --
        // value segment before its scheme segment -- is judged
        // by [`reverse_scheme_split`].
        let scheme = !reversed;
        for reading in barrier_readings {
            if has_unknown_entity {
                if unresolvable_name_carries_credential(&reading)
                    || value_carries_credential_inner(&reading.replace(UNKNOWN_ENTITY, ""), scheme)
                    || value_carries_credential_inner(&reading.replace(UNKNOWN_ENTITY, " "), scheme)
                {
                    return true;
                }
            } else if value_carries_credential_inner(&reading, scheme) {
                return true;
            }
        }
    }
    false
}

/// True when a value segment precedes its auth-scheme segment:
/// the last few segments spell or end with a scheme word
/// (`Bearer`, `Basic`, `Token`) and the segment before them
/// ends with a bare value token long enough to be a
/// credential. The forward twin is the scheme form in the
/// joined reading; reversed, the scheme word must sit at the
/// end of the sequence so benign reversed prose naming a
/// scheme (`token expired`, adjacent credential keys) does
/// not invent a value.
fn reverse_scheme_split(segments: &[Segment]) -> bool {
    for suffix_len in 1..=4.min(segments.len().saturating_sub(1)) {
        let split = segments.len() - suffix_len;
        for joiner in ["", " "] {
            let suffix = segments[split..]
                .iter()
                .map(|segment| &*segment.text)
                .collect::<Vec<_>>()
                .join(joiner);
            if suffix.contains(REDACTED_BARRIER) {
                continue;
            }
            let suffix = suffix.trim().trim_end_matches([':', ';', ',']);
            let last_word = suffix
                .rsplit(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_ascii_alphanumeric());
            if !matches!(
                crate::url::normalize_name(last_word).as_str(),
                "bearer" | "basic" | "token" | "digest" | "negotiate" | "apikey"
            ) {
                continue;
            }
            // The value token ending the segments before the
            // scheme, glued across a split value.
            for prefix_len in 1..=4.min(split) {
                let prefix = segments[split - prefix_len..split]
                    .iter()
                    .map(|segment| &*segment.text)
                    .collect::<Vec<_>>()
                    .join("");
                let token = prefix
                    .split_whitespace()
                    .last()
                    .unwrap_or("")
                    .trim_matches(|c: char| !is_credential_value_byte(c as u8) || !c.is_ascii());
                // A value glued across segments, or carried in
                // a name segment, must carry a digit or
                // credential punctuation: joined benign words
                // (`keep` + `title`) and a long key name
                // (`description` before a `Bearer` value) are
                // not a value token.
                let name_prefix = segments[split - prefix_len..split]
                    .iter()
                    .any(|segment| segment.name);
                let glued_value = (prefix_len == 1 && !name_prefix)
                    || token.bytes().any(|byte| {
                        byte.is_ascii_digit()
                            || matches!(byte, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
                    });
                if glued_value && token.len() >= 8 && token.bytes().all(is_credential_value_byte) {
                    return true;
                }
            }
        }
    }
    false
}

/// True when either segment sequence carries a credential: all
/// segments (attribute and comment content included, for a piece
/// carried there) and the text-only sequence (transparent markup
/// excluded, for a piece split across it).
fn judge_segment_sequences(
    segments: &[Segment],
    text_segments: &[Segment],
    budget: &mut usize,
) -> bool {
    if judge_segments(segments, budget) {
        return true;
    }
    let identical = segments.len() == text_segments.len()
        && segments
            .iter()
            .zip(text_segments)
            .all(|(a, b)| std::rc::Rc::ptr_eq(&a.text, &b.text));
    !identical && judge_segments(text_segments, budget)
}

/// XML entity decoding for character data and attribute values:
/// the five predefined entities and character references decode,
/// an unknown reference becomes [`UNKNOWN_ENTITY`], and a bare
/// `&` stays literal.
fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&sanitize_sentinel(&rest[..amp]));
        let after = &rest[amp + 1..];
        let reference_len = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '#' | '.' | '-' | '_'))
            .map(|c| c.len_utf8())
            .sum::<usize>();
        let reference = &after[..reference_len];
        if reference.is_empty() || !after[reference_len..].starts_with(';') {
            out.push('&');
            rest = after;
            continue;
        }
        match reference {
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
                match decoded {
                    Some(c) if c == UNKNOWN_ENTITY => out.push('\u{E001}'),
                    Some(c) => out.push(c),
                    None => out.push(UNKNOWN_ENTITY),
                }
            }
        }
        rest = &after[reference_len + 1..];
    }
    out.push_str(&sanitize_sentinel(rest));
    out
}

/// Replace each whitespace- or quote-delimited token whose encoded
/// layers carry a credential with the marker, keeping the rest of
/// the text: an encoded credential inside prose, a JSON string, or
/// XML character data has no pair or element to redact, so the
/// token is the unit that goes.
fn redact_encoded_tokens(text: &str) -> String {
    if !text.contains(['%', '&', '+']) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut token_start = 0;
    for (index, c) in text.char_indices() {
        if c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`') {
            let token = &text[token_start..index];
            if encoded_layers_carry_credential(token) {
                out.push_str(REDACTED);
            } else {
                out.push_str(token);
            }
            out.push(c);
            token_start = index + c.len_utf8();
        }
    }
    let token = &text[token_start..];
    if encoded_layers_carry_credential(token) {
        out.push_str(REDACTED);
    } else {
        out.push_str(token);
    }
    out
}

/// Parser-based JSON redaction: a body that parses as a JSON
/// object or array is walked as a value — every value under a
/// credential key redacts whole, whatever its type (string,
/// number, array, object), and the key check sees the decoded
/// key, so an escaped spelling (`tok\u0065n`) cannot smuggle its
/// value past. String values elsewhere still pass the URL and
/// credential-shape redaction, and an object's or array's
/// segments are judged joined, so a credential split across
/// string values redacts the container whole. The result is
/// re-serialized compactly: a preview, not a round-trip. `None`
/// when the body is not JSON, so the caller falls through to the
/// next shape.
fn redact_json_body(body: &str) -> Option<String> {
    let trimmed = body.trim().trim_start_matches('\u{feff}').trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }
    let mut value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let mut budget = segment_budget(body.len());
    redact_json_value(&mut value, &mut budget);
    serde_json::to_string(&value).ok()
}

/// Redact one JSON value in place, returning its residual
/// segments (keys interleaved, and values only) and whether they
/// were already judged joined.
fn redact_json_value(
    value: &mut serde_json::Value,
    budget: &mut usize,
) -> (Segments, Segments, bool) {
    match value {
        serde_json::Value::Object(map) => {
            let mut segments: Segments = Vec::new();
            let mut text_segments: Segments = Vec::new();
            for (key, item) in map.iter_mut() {
                let mut key_segment = residual_segment(&sanitize_sentinel(key), false);
                key_segment.name = true;
                segments.push(key_segment);
                if crate::url::is_credential_name(key) || name_is_unresolvable(key) {
                    let empty = match &*item {
                        serde_json::Value::String(text) => text.is_empty(),
                        serde_json::Value::Array(items) => items.is_empty(),
                        serde_json::Value::Object(map) => map.is_empty(),
                        serde_json::Value::Null => true,
                        _ => false,
                    };
                    if !empty {
                        *item = serde_json::Value::String(REDACTED.to_string());
                    }
                    segments.push(residual_segment(REDACTED, false));
                    text_segments.push(residual_segment(REDACTED, false));
                } else {
                    let (child, child_text, _) = redact_json_value(item, budget);
                    segments.extend(child);
                    text_segments.extend(child_text);
                }
            }
            segments.retain(|segment| !segment.text.is_empty());
            text_segments.retain(|segment| !segment.text.is_empty());
            if judge_segment_sequences(&segments, &text_segments, budget) {
                *value = serde_json::Value::String(REDACTED.to_string());
                let barrier = vec![residual_segment(REDACTED, false)];
                return (barrier.clone(), barrier, true);
            }
            (segments, text_segments, true)
        }
        serde_json::Value::Array(items) => {
            let mut segments: Segments = Vec::new();
            let mut text_segments: Segments = Vec::new();
            let mut judged = true;
            for item in items.iter_mut() {
                let (child, child_text, child_judged) = redact_json_value(item, budget);
                if segments.is_empty() && text_segments.is_empty() {
                    judged = child_judged;
                } else if !child.is_empty() || !child_text.is_empty() {
                    judged = false;
                }
                segments.extend(child);
                text_segments.extend(child_text);
            }
            segments.retain(|segment| !segment.text.is_empty());
            text_segments.retain(|segment| !segment.text.is_empty());
            if !judged && judge_segment_sequences(&segments, &text_segments, budget) {
                *value = serde_json::Value::String(REDACTED.to_string());
                let barrier = vec![residual_segment(REDACTED, false)];
                return (barrier.clone(), barrier, true);
            }
            (segments, text_segments, true)
        }
        serde_json::Value::String(text) => {
            *text = redact_credential_shapes(&crate::url::redact_credentials_in_text(
                &redact_body_scan(text),
            ));
            let segment = vec![residual_segment(&sanitize_sentinel(text), false)];
            (segment.clone(), segment, true)
        }
        other => {
            let segment = vec![residual_segment(&other.to_string(), false)];
            (segment.clone(), segment, true)
        }
    }
}

/// Parser-based XML redaction: the body is walked as quick-xml
/// events with raw spans, so non-credential content passes through
/// byte-identical while a credential element's whole content —
/// text, CDATA, nested markup, attributes on the tag — redacts,
/// as does a credential attribute's value and the content of an
/// element whose `name` attribute names a credential (the OBS
/// token shape, entity spellings decoded for the check). Each
/// element frame also accumulates its residual segments —
/// character data, attribute values, comment and processing
/// instruction content, child elements — and judges them joined
/// when the frame closes, so a credential split across
/// transparent markup redacts the frame content instead of
/// leaking piece by piece. Malformed markup fails closed —
/// completed spans stand, open credential content masks through
/// the end of the body, an unparsable tail redacts whole — rather
/// than discarding the walk. `None` only when the body holds no
/// element and nothing redacted, so the caller falls through to
/// the name scan.
fn redact_xml_body(body: &str) -> Option<String> {
    use quick_xml::events::Event;

    let trimmed = body.trim_start_matches('\u{feff}');
    let base = body.len() - trimmed.len();
    if !trimmed.trim_start().starts_with('<') {
        return None;
    }
    let mut reader = quick_xml::Reader::from_str(trimmed);
    let config = reader.config_mut();
    config.trim_text(false);
    config.check_end_names = false;
    config.allow_dangling_amp = true;
    config.allow_unmatched_ends = true;

    let mut stack: Vec<XmlFrame> = Vec::new();
    let mut top = SegmentAcc::new();
    let mut spans: Vec<(usize, usize, Option<String>)> = Vec::new();
    let mut saw_element = false;
    let mut budget = segment_budget(body.len());
    // Consecutive character-data events (text, entity references,
    // CDATA) form one span: a credential split across them
    // (`Bearer&#32;...`, `Bearer <![CDATA[...]]>`) is one value
    // to an XML reader, so it is judged as one here.
    let mut pending: Option<(usize, usize, String)> = None;
    loop {
        let start = base + reader.buffer_position() as usize;
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => {
                // An unparsable tail (unterminated comment, CDATA,
                // or tag) redacts whole; completed spans and open
                // frames close at its start.
                flush_into(body, &mut spans, &mut pending, &mut stack, &mut top);
                if !saw_element && spans.is_empty() {
                    // Nothing markup-shaped was read (`<3
                    // hearts`, one unterminated construct): the
                    // name scan judges the whole body.
                    return None;
                }
                if start < body.len() {
                    spans.push((start, body.len(), None));
                }
                close_frames_to(
                    &mut stack,
                    &mut top,
                    &mut spans,
                    &mut budget,
                    0,
                    start,
                    body.len(),
                );
                break;
            }
        };
        let end = base + reader.buffer_position() as usize;
        match event {
            Event::Text(text) => {
                let decoded = decode_entities(&text);
                push_character_data(body, &mut spans, &mut pending, start, end, &decoded);
            }
            Event::CData(text) => {
                let decoded = sanitize_sentinel(&text).into_owned();
                push_character_data(body, &mut spans, &mut pending, start, end, &decoded);
            }
            Event::GeneralRef(reference) => {
                let decoded = match reference.resolve_char_ref() {
                    Ok(Some(c)) if c == UNKNOWN_ENTITY => "\u{E001}".to_string(),
                    Ok(Some(c)) => c.to_string(),
                    Ok(None) => match &*reference {
                        "amp" => "&".to_string(),
                        "lt" => "<".to_string(),
                        "gt" => ">".to_string(),
                        "apos" => "'".to_string(),
                        "quot" => "\"".to_string(),
                        _ => UNKNOWN_ENTITY.to_string(),
                    },
                    Err(_) => UNKNOWN_ENTITY.to_string(),
                };
                push_character_data(body, &mut spans, &mut pending, start, end, &decoded);
            }
            Event::Start(tag) => {
                flush_into(body, &mut spans, &mut pending, &mut stack, &mut top);
                saw_element = true;
                let (credential, attr_segments) = match xml_tag_credential(&tag, start, &mut spans)
                {
                    Some(parsed) => parsed,
                    None => {
                        // An unparsable attribute list fails
                        // closed: the tag redacts and its
                        // content counts as credential content.
                        spans.push((start, end, None));
                        (true, vec![residual_segment(REDACTED, false)])
                    }
                };
                let mut acc = SegmentAcc::new();
                if judge_segments(&attr_segments, &mut budget) {
                    spans.push((start, end, None));
                    acc.add(
                        vec![residual_segment(REDACTED, false)],
                        Vec::new(),
                        true,
                        None,
                    );
                } else {
                    acc.add(attr_segments, Vec::new(), true, None);
                }
                stack.push(XmlFrame {
                    name: tag.name().as_ref().to_string(),
                    credential,
                    content_start: end,
                    raw_start: start,
                    acc,
                });
            }
            Event::Empty(tag) => {
                flush_into(body, &mut spans, &mut pending, &mut stack, &mut top);
                saw_element = true;
                let attr_segments = match xml_tag_credential(&tag, start, &mut spans) {
                    Some((_, attr_segments)) => attr_segments,
                    None => {
                        spans.push((start, end, None));
                        vec![residual_segment(REDACTED, false)]
                    }
                };
                let segments = if judge_segments(&attr_segments, &mut budget) {
                    spans.push((start, end, None));
                    vec![residual_segment(REDACTED, false)]
                } else {
                    attr_segments
                };
                add_to_current(
                    &mut stack,
                    &mut top,
                    segments,
                    Vec::new(),
                    true,
                    Some((start, end)),
                );
            }
            Event::End(tag) => {
                flush_into(body, &mut spans, &mut pending, &mut stack, &mut top);
                let name = tag.name().as_ref().to_string();
                // An unmatched end tag is transparent markup: it
                // must not discard the spans already collected.
                if let Some(pos) = stack.iter().rposition(|frame| frame.name == name) {
                    close_frames_to(
                        &mut stack,
                        &mut top,
                        &mut spans,
                        &mut budget,
                        pos,
                        start,
                        end,
                    );
                }
            }
            Event::Eof => {
                flush_into(body, &mut spans, &mut pending, &mut stack, &mut top);
                // Elements left open close at the end of the body:
                // open credential content masks through it.
                close_frames_to(
                    &mut stack,
                    &mut top,
                    &mut spans,
                    &mut budget,
                    0,
                    body.len(),
                    body.len(),
                );
                break;
            }
            // Comments, processing instructions, and the XML
            // declaration are not credential elements, but their
            // content can carry a credential assignment or one
            // piece of a split credential: scan the span and keep
            // its content as a segment of the enclosing frame.
            Event::Comment(_) | Event::PI(_) | Event::Decl(_) => {
                flush_into(body, &mut spans, &mut pending, &mut stack, &mut top);
                let inner = &body[start..end];
                let scanned = redact_body_scan(inner);
                if scanned != inner {
                    spans.push((start, end, Some(scanned)));
                }
                let content = markup_content(inner);
                let segment =
                    residual_segment(&sanitize_sentinel(&redact_body_scan(content)), false);
                add_to_current(
                    &mut stack,
                    &mut top,
                    vec![segment],
                    Vec::new(),
                    true,
                    Some((start, end)),
                );
            }
            // A DOCTYPE can declare entities carrying anything:
            // it never rides the preview.
            Event::DocType(_) => {
                flush_into(body, &mut spans, &mut pending, &mut stack, &mut top);
                spans.push((start, end, None));
            }
        }
    }
    if !saw_element && spans.is_empty() {
        return None;
    }
    // Character data outside the root element is a frame of its
    // own: a credential split across the root boundary redacts
    // the span its segments cover.
    if !top.judged
        && judge_segment_sequences(&top.segments, &top.text_segments, &mut budget)
        && let Some((span_start, span_end)) = top.span
    {
        spans.push((span_start, span_end, None));
    }
    // Outermost span wins: a credential element's content span
    // contains any attribute spans inside it.
    spans.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut out = String::with_capacity(body.len());
    let mut copied = 0;
    for (span_start, span_end, replacement) in spans {
        if span_start < copied {
            continue;
        }
        out.push_str(&body[copied..span_start]);
        out.push_str(replacement.as_deref().unwrap_or(REDACTED));
        copied = span_end;
    }
    out.push_str(&body[copied..]);
    Some(out)
}

/// Close every frame above `pos`, innermost first, so residual
/// segments reach the frame that contains them. A credential
/// frame's content span runs to `content_end`; a frame whose
/// joined segments carry a credential redacts the same span. A
/// mismatched close (`<a><password>x</a>`) drains the credential
/// frame it implicitly closes the same way.
fn close_frames_to(
    stack: &mut Vec<XmlFrame>,
    top: &mut SegmentAcc,
    spans: &mut Vec<(usize, usize, Option<String>)>,
    budget: &mut usize,
    pos: usize,
    content_end: usize,
    raw_end: usize,
) {
    while stack.len() > pos {
        let Some(frame) = stack.pop() else { break };
        let raw = (frame.raw_start, raw_end);
        let (segments, text_segments) = if frame.credential {
            if content_end > frame.content_start {
                spans.push((frame.content_start, content_end, None));
                let barrier = vec![residual_segment(REDACTED, false)];
                (barrier.clone(), barrier)
            } else {
                (Vec::new(), Vec::new())
            }
        } else if !frame.acc.judged
            && judge_segment_sequences(&frame.acc.segments, &frame.acc.text_segments, budget)
        {
            // The joined credential may carry a piece in an
            // attribute value, so the span covers the tag as
            // well as the content.
            if content_end > frame.raw_start {
                spans.push((frame.raw_start, content_end, None));
            }
            let barrier = vec![residual_segment(REDACTED, false)];
            (barrier.clone(), barrier)
        } else {
            (frame.acc.segments, frame.acc.text_segments)
        };
        let segments: Segments = segments
            .into_iter()
            .map(|mut segment| {
                segment.direct = false;
                segment
            })
            .collect();
        let text_segments: Segments = text_segments
            .into_iter()
            .map(|mut segment| {
                segment.direct = false;
                segment
            })
            .collect();
        add_to_current(stack, top, segments, text_segments, true, Some(raw));
    }
}

/// One open XML element frame.
struct XmlFrame {
    name: String,
    credential: bool,
    content_start: usize,
    raw_start: usize,
    acc: SegmentAcc,
}

/// The residual segments accumulated for one frame, whether they
/// were already judged joined as they stand, and the raw span
/// they cover at the top level.
struct SegmentAcc {
    segments: Segments,
    text_segments: Segments,
    judged: bool,
    span: Option<(usize, usize)>,
}

impl SegmentAcc {
    fn new() -> Self {
        SegmentAcc {
            segments: Vec::new(),
            text_segments: Vec::new(),
            judged: true,
            span: None,
        }
    }

    /// Add residual segments: an unchanged inheritance keeps the
    /// judged flag, any addition beside existing segments needs a
    /// fresh joined judging.
    fn add(
        &mut self,
        segments: Segments,
        text_segments: Segments,
        judged: bool,
        raw: Option<(usize, usize)>,
    ) {
        let segments: Segments = segments
            .into_iter()
            .filter(|segment| !segment.text.is_empty())
            .collect();
        let text_segments: Segments = text_segments
            .into_iter()
            .filter(|segment| !segment.text.is_empty())
            .collect();
        if self.segments.is_empty() && self.text_segments.is_empty() {
            self.segments = segments;
            self.text_segments = text_segments;
            self.judged = judged;
        } else if !segments.is_empty() || !text_segments.is_empty() {
            self.segments.extend(segments);
            self.text_segments.extend(text_segments);
            self.judged = false;
        }
        if let Some((start, end)) = raw {
            self.span = Some(match self.span {
                Some((span_start, span_end)) => (span_start.min(start), span_end.max(end)),
                None => (start, end),
            });
        }
    }
}

/// Add residual segments to the innermost open frame, or to the
/// top-level accumulator outside any element.
fn add_to_current(
    stack: &mut [XmlFrame],
    top: &mut SegmentAcc,
    segments: Segments,
    text_segments: Segments,
    judged: bool,
    raw: Option<(usize, usize)>,
) {
    match stack.last_mut() {
        Some(frame) => frame.acc.add(segments, text_segments, judged, raw),
        None => top.add(segments, text_segments, judged, raw),
    }
}

/// The content of a comment, processing instruction, or XML
/// declaration span: between the delimiters, past the target
/// name for an instruction.
fn markup_content(inner: &str) -> &str {
    if let Some(content) = inner
        .strip_prefix("<!--")
        .and_then(|rest| rest.strip_suffix("-->"))
    {
        return content;
    }
    if let Some(content) = inner
        .strip_prefix("<?")
        .and_then(|rest| rest.strip_suffix("?>"))
    {
        return match content.find(|c: char| c.is_whitespace()) {
            Some(pos) => content[pos..].trim_start(),
            None => "",
        };
    }
    inner
}

/// Append one character-data event to the pending span, flushing
/// the previous span first when the events are not contiguous.
fn push_character_data(
    body: &str,
    spans: &mut Vec<(usize, usize, Option<String>)>,
    pending: &mut Option<(usize, usize, String)>,
    start: usize,
    end: usize,
    decoded: &str,
) {
    match pending {
        Some((_, pending_end, pending_decoded)) if *pending_end == start => {
            *pending_end = end;
            pending_decoded.push_str(decoded);
        }
        _ => {
            let _ = flush_character_data(body, spans, pending);
            *pending = Some((start, end, decoded.to_string()));
        }
    }
}

/// Judge one coalesced character-data span: the raw span scans as
/// text, and the decoded concatenation is checked whole, so a
/// credential split across text, entity, and CDATA events redacts
/// even when no single event carries it. The scanned form stands
/// when it no longer carries the credential; otherwise the whole
/// span redacts. Returns the span's residual segment.
fn flush_character_data(
    body: &str,
    spans: &mut Vec<(usize, usize, Option<String>)>,
    pending: &mut Option<(usize, usize, String)>,
) -> Option<(Segment, usize, usize)> {
    let (start, end, decoded) = pending.take()?;
    let raw = &body[start..end];
    let scanned = redact_text(raw);
    let residual = decode_character_data(&scanned);
    let carries = |text: &str| {
        unresolvable_name_carries_credential(text)
            || value_carries_credential(&text.replace(UNKNOWN_ENTITY, ""))
            || value_carries_credential(&text.replace(UNKNOWN_ENTITY, " "))
    };
    if carries(&decoded) && carries(&residual) {
        spans.push((start, end, None));
        Some((residual_segment(REDACTED, false), start, end))
    } else {
        if scanned != raw {
            spans.push((start, end, Some(scanned)));
        }
        let segment = residual_segment(&residual, true);
        (!segment.text.is_empty()).then_some((segment, start, end))
    }
}

/// Flush the pending character-data span into the enclosing
/// frame's segments.
fn flush_into(
    body: &str,
    spans: &mut Vec<(usize, usize, Option<String>)>,
    pending: &mut Option<(usize, usize, String)>,
    stack: &mut [XmlFrame],
    top: &mut SegmentAcc,
) {
    if let Some((segment, start, end)) = flush_character_data(body, spans, pending) {
        add_to_current(
            stack,
            top,
            vec![segment.clone()],
            vec![segment],
            true,
            Some((start, end)),
        );
    }
}

/// The character data a raw span reads as: CDATA wrappers drop,
/// entity spellings decode, an unknown reference becomes
/// [`UNKNOWN_ENTITY`]. Used to re-judge a scanned span.
fn decode_character_data(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    loop {
        let Some(open) = rest.find("<![CDATA[") else {
            out.push_str(&decode_entities(rest));
            return out;
        };
        out.push_str(&decode_entities(&rest[..open]));
        let after = &rest[open + "<![CDATA[".len()..];
        match after.find("]]>") {
            Some(close) => {
                out.push_str(&sanitize_sentinel(&after[..close]));
                rest = &after[close + "]]>".len()..];
            }
            None => {
                out.push_str(&sanitize_sentinel(after));
                return out;
            }
        }
    }
}

/// Whether an XML tag is a credential element — its local name is
/// credential-bearing, or a `name` attribute's decoded value is —
/// recording a redaction span for every credential attribute's
/// value and returning every attribute's residual segment.
/// `tag_start` is the `<` position in the body. `None` when an
/// attribute does not parse; the caller fails closed on the tag.
fn xml_tag_credential(
    tag: &quick_xml::events::BytesStart<'_>,
    tag_start: usize,
    spans: &mut Vec<(usize, usize, Option<String>)>,
) -> Option<(bool, Segments)> {
    let local = tag.local_name().as_ref().to_string();
    let mut credential = crate::url::is_credential_name(&local) || name_is_unresolvable(&local);
    // Attribute values borrow from the tag buffer, whose start is
    // the name's start, one byte past the `<` in the body.
    let buffer_start = tag.name().as_ref().as_ptr() as usize;
    let mut attributes: Vec<(String, usize, String)> = Vec::new();
    for attr in tag.attributes().with_checks(false) {
        let attr = attr.ok()?;
        let key = attr.key.as_ref().to_string();
        let key_local = key.rsplit(':').next().unwrap_or(&key).to_string();
        if crate::url::normalize_name(&key_local) == "name"
            && decoded_name_is_credential(&attr.value)
        {
            credential = true;
        }
        if attr.value.is_empty() {
            continue;
        }
        // The value borrows from the tag buffer; a value that
        // does not point inside it has no span to redact, so the
        // whole body falls through to the name scan.
        let value_offset = (attr.value.as_ptr() as usize).checked_sub(buffer_start)?;
        if value_offset + attr.value.len() > tag.attributes_raw().len() + tag.name().as_ref().len()
        {
            return None;
        }
        attributes.push((
            key_local,
            tag_start + 1 + value_offset,
            attr.value.as_ref().to_string(),
        ));
    }
    let mut segments: Segments = Vec::new();
    for (key_local, value_start, value) in attributes {
        // A credential element's attribute values are part of
        // the credential, the `name` attribute that names it
        // aside; a credential-named or unresolvable attribute
        // name redacts its value on any element.
        if (credential && crate::url::normalize_name(&key_local) != "name")
            || crate::url::is_credential_name(&key_local)
            || name_is_unresolvable(&key_local)
        {
            spans.push((value_start, value_start + value.len(), None));
            segments.push(residual_segment(REDACTED, false));
        } else {
            // A non-credential attribute can still carry a
            // credential assignment in its value.
            let scanned = redact_body_scan(&value);
            if scanned != value {
                spans.push((
                    value_start,
                    value_start + value.len(),
                    Some(scanned.clone()),
                ));
            }
            segments.push(residual_segment(&decode_entities(&scanned), false));
        }
    }
    Some((credential, segments))
}

/// Parser-based form redaction: a body in
/// `application/x-www-form-urlencoded` shape (`name=value` pairs
/// joined by `&`, no whitespace or markup) has each pair name
/// decoded layer by layer before the credential check, so an
/// encoded spelling (`tok%65n=...`) cannot smuggle its value
/// past, and each decoded value gets the full name-scan, URL, and
/// credential-shape checks, so a neutral field carrying an
/// encoded credentialed URL or auth scheme redacts whole.
/// Non-credential pairs pass through verbatim. `None` when the
/// body is not form-shaped.
fn redact_form_body(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.chars().any(|c| {
            c.is_whitespace() || matches!(c, '<' | '>' | '{' | '}' | '[' | ']' | '"' | '\'')
        })
    {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    for (index, pair) in trimmed.split('&').enumerate() {
        let (name, value) = pair.split_once('=')?;
        if name.is_empty() || name.contains(';') {
            // A `;` in a pair name is the tail of an entity
            // reference the `&` split cut in half
            // (`tok&foo;n=...`): not a form body, so the name
            // scan judges it and fails the unresolvable name
            // closed.
            return None;
        }
        if index > 0 {
            out.push('&');
        }
        let decoded_value = crate::url::percent_decode(&value.replace('+', " "));
        let nested = value_carries_credential(&decoded_value);
        if (encoded_name_is_credential(name) || nested) && !value.is_empty() {
            out.push_str(name);
            out.push('=');
            out.push_str(REDACTED);
        } else {
            out.push_str(pair);
        }
    }
    Some(out)
}

/// Redact credential-looking values in `body`, replacing each value
/// with `[redacted]`. The body is read by the parser for its shape
/// first — JSON ([`redact_json_body`]), XML ([`redact_xml_body`]),
/// form pairs ([`redact_form_body`]) — so a structured value, a
/// CDATA section, a nested element, or an encoded name spelling
/// cannot smuggle a credential past a name scan. A body in none of
/// those shapes (prose, YAML-ish assignments, malformed markup)
/// goes through the name scan ([`redact_body_scan`]). Every path
/// ends with the URL and credential-shape redaction, so a
/// credentialed URL or a bare `Bearer <value>` never rides the
/// preview whatever carried it. The redaction never fails: an
/// unparsable body still scans.
pub fn redact_body(body: &str) -> String {
    if let Some(redacted) = redact_json_body(body)
        .or_else(|| redact_xml_body(body))
        .or_else(|| redact_form_body(body))
    {
        return redact_credential_shapes(&crate::url::redact_credentials_in_text(&redacted));
    }
    let scanned = redact_body_scan(body);
    // Markup in a body no parser claimed is still transparent to
    // a reader: a credential split across a comment or tag in
    // prose redacts whole, judged over the scanned segments.
    if scanned.contains('<') {
        let (segments, text_segments) = markup_segments(&scanned);
        let mut budget = segment_budget(body.len());
        if judge_segment_sequences(&segments, &text_segments, &mut budget) {
            return REDACTED.to_string();
        }
    }
    redact_credential_shapes(&crate::url::redact_credentials_in_text(&scanned))
}

/// The residual segments of scanned prose split at markup: text
/// chunks, comment and instruction content, tag names, and
/// attribute values, in order.
fn markup_segments(scanned: &str) -> (Segments, Segments) {
    let mut segments: Segments = Vec::new();
    let mut rest = scanned;
    while !rest.is_empty() {
        if !rest.starts_with('<') {
            let end = rest.find('<').unwrap_or(rest.len());
            segments.push(residual_segment(&sanitize_sentinel(&rest[..end]), true));
            rest = &rest[end..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("<!--") {
            match after.find("-->") {
                Some(close) => {
                    segments.push(residual_segment(&sanitize_sentinel(&after[..close]), false));
                    rest = &after[close + "-->".len()..];
                }
                None => {
                    segments.push(residual_segment(&sanitize_sentinel(after), false));
                    break;
                }
            }
            continue;
        }
        if rest.starts_with("<?") {
            match rest.find("?>") {
                Some(close) => {
                    let content = markup_content(&rest[..close + "?>".len()]);
                    segments.push(residual_segment(&sanitize_sentinel(content), false));
                    rest = &rest[close + "?>".len()..];
                }
                None => break,
            }
            continue;
        }
        // A tag: runs to the first `>` outside quotes.
        let bytes = rest.as_bytes();
        let mut quote = 0u8;
        let mut close = None;
        for (index, byte) in bytes.iter().enumerate().skip(1) {
            match (quote, byte) {
                (0, b'"' | b'\'') => quote = *byte,
                (0, b'>') => {
                    close = Some(index);
                    break;
                }
                (q, b) if *b == q => quote = 0,
                _ => {}
            }
        }
        let Some(close) = close else {
            segments.push(residual_segment(&sanitize_sentinel(rest), false));
            break;
        };
        let inner = rest[1..close].trim_start_matches('/');
        let (name_end, name) = read_name(inner, 0).unwrap_or((0, ""));
        if !name.is_empty() {
            let mut name_segment = residual_segment(&sanitize_sentinel(name), false);
            name_segment.name = true;
            segments.push(name_segment);
        }
        // Attribute values, quoted or bare.
        let mut pos = name_end;
        let inner_bytes = inner.as_bytes();
        while pos < inner_bytes.len() {
            while pos < inner_bytes.len()
                && (inner_bytes[pos].is_ascii_whitespace() || inner_bytes[pos] == b'/')
            {
                pos += 1;
            }
            let Some((attr_end, _)) = read_name(inner, pos) else {
                break;
            };
            pos = attr_end;
            while pos < inner_bytes.len() && inner_bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= inner_bytes.len() || inner_bytes[pos] != b'=' {
                continue;
            }
            pos += 1;
            while pos < inner_bytes.len() && inner_bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= inner_bytes.len() {
                break;
            }
            if inner_bytes[pos] == b'"' || inner_bytes[pos] == b'\'' {
                match scan_quoted(inner, pos, inner_bytes[pos]) {
                    Some(value_close) => {
                        segments.push(residual_segment(
                            &decode_entities(&inner[pos + 1..value_close]),
                            false,
                        ));
                        pos = value_close + 1;
                    }
                    None => break,
                }
            } else {
                let value_start = pos;
                while pos < inner_bytes.len()
                    && !inner_bytes[pos].is_ascii_whitespace()
                    && inner_bytes[pos] != b'/'
                {
                    pos += 1;
                }
                segments.push(residual_segment(
                    &decode_entities(&inner[value_start..pos]),
                    false,
                ));
            }
        }
        rest = &rest[close + 1..];
    }
    segments.retain(|segment| !segment.text.is_empty());
    let text_segments: Segments = segments
        .iter()
        .filter(|segment| segment.direct)
        .cloned()
        .collect();
    (segments, text_segments)
}

/// The name scan plus the encoded-token pass: a token whose
/// encoded layers carry a credential redacts even when no literal
/// assignment is present.
fn redact_body_scan(body: &str) -> String {
    redact_encoded_tokens(&redact_body_scan_plain(body))
}

/// The name-scan fallback for bodies no parser claims: a credential
/// name next to its value — an XML attribute (`name="value"`), a
/// JSON pair (`"name": "value"`), a bare assignment (`name: value`,
/// `name=value`, quoted or unquoted), element text
/// (`<name>value</name>`, including a namespace prefix, or
/// `<tag name="credential">value</tag>`) — redacts the value,
/// keeping the name and quote style. A malformed credential
/// element or an unterminated quoted or structured value masks
/// through its close or the end of the body; an empty value
/// copies through verbatim.
fn redact_body_scan_plain(body: &str) -> String {
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some((text_start, text_end)) = credential_element_text(body, i) {
                out.push_str(&body[i..text_start]);
                if text_end > text_start {
                    out.push_str(REDACTED);
                }
                i = text_end;
                continue;
            }
            out.push('<');
            i += 1;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            if let Some((value_start, value_end)) = try_redact_quoted_name(body, i, bytes[i]) {
                out.push_str(&body[i..value_start]);
                out.push_str(REDACTED);
                i = value_end;
                continue;
            }
            let len = body[i..].chars().next().unwrap().len_utf8();
            out.push_str(&body[i..i + len]);
            i += len;
            continue;
        }
        if (bytes[i].is_ascii_alphabetic()
            || matches!(bytes[i], b'&' | b'%' | b'\\')
            || ('\u{ff21}'..='\u{ff5a}').contains(&body[i..].chars().next().unwrap())
            || crate::url::is_name_format_char(body[i..].chars().next().unwrap()))
            && let Some((after_name, unresolvable)) =
                read_name_candidate_inner(body, i, false, true)
        {
            let name = &body[i..after_name];
            if unresolvable {
                // The name cannot be resolved, so its value
                // shape is unknown too: an assignment masks the
                // whole line, and a scheme-shaped value token
                // after whitespace masks as a scheme's would.
                if let Some((value_start, value_end)) =
                    assignment_value(body, after_name, ValueShape::Line)
                        .or_else(|| truncated_assignment_value(body, after_name))
                {
                    out.push_str(&body[i..value_start]);
                    out.push_str(REDACTED);
                    i = value_end;
                    continue;
                }
                let mut pos = after_name;
                if pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    let value_start = pos;
                    while pos < bytes.len() && is_credential_value_byte(bytes[pos]) {
                        pos += 1;
                    }
                    if pos - value_start >= 8 {
                        out.push_str(&body[i..value_start]);
                        out.push_str(REDACTED);
                        i = pos;
                        continue;
                    }
                }
                out.push_str(name);
                i = after_name;
                continue;
            }
            if crate::url::is_credential_name(name)
                && let Some((value_start, value_end)) =
                    assignment_value(body, after_name, value_shape(name))
                        .or_else(|| truncated_assignment_value(body, after_name))
            {
                out.push_str(&body[i..value_start]);
                out.push_str(REDACTED);
                i = value_end;
                continue;
            }
            // No later start inside an unredacted name can redact: copy it whole.
            out.push_str(name);
            i = after_name;
            continue;
        }
        let len = body[i..].chars().next().unwrap().len_utf8();
        out.push_str(&body[i..i + len]);
        i += len;
    }
    out
}

fn is_binary_body(body: &str) -> bool {
    body.bytes()
        .any(|b| b == 0 || b == 0x7f || (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t'))
}

/// The body preview printed behind `--debug-body`: a binary body is
/// never dumped (`<binary body, N bytes>`); a text body has its
/// credential values redacted ([`redact_body`]) and is truncated
/// at [`DEBUG_BODY_CAP`] bytes, at
/// a character boundary, with a marker naming the original body's
/// total length (the redacted form can be shorter, so the marker
/// never names the redacted length).
pub fn format_body_preview(body: &str) -> String {
    if is_binary_body(body) {
        return format!("<binary body, {} bytes>", body.len());
    }
    let redacted = redact_body(body);
    // Terminal control and bidirectional / format characters are
    // stripped, leaving a marker where characters were removed:
    // the preview is printed raw to the terminal, and a text body
    // may carry a raw C1 control character (the binary check only
    // catches C0 bytes). Newlines survive: they are the preview's
    // own line structure.
    let redacted = strip_terminal_controls_marked(&redacted);
    if redacted.len() <= DEBUG_BODY_CAP {
        return redacted;
    }
    let mut end = DEBUG_BODY_CAP;
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}... [truncated, {} bytes total]",
        &redacted[..end],
        body.len()
    )
}

/// True when `c` may reach the terminal: everything outside the classes [`strip_terminal_controls`] removes — tab and newline survive, and `prjconf` escapes (rather than strips) the same classes.
pub(crate) fn is_terminal_safe(c: char) -> bool {
    !is_sanitize_stripped(c)
}

/// A stripped character: C0 controls except tab/newline, DEL, C1 controls, bidi/directional marks, zero-width characters, and the Unicode Tags block — the same classes the script's `_sanitize.sanitize` strips.
fn is_sanitize_stripped(c: char) -> bool {
    matches!(c,
        '\u{00}'..='\u{08}' | '\u{0b}'..='\u{1f}'
        | '\u{7f}'
        | '\u{80}'..='\u{9f}'
        | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        | '\u{200e}' | '\u{200f}' | '\u{061c}'
        | '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}'
        | '\u{e0000}'..='\u{e007f}')
}

/// Untrusted input printed raw: eat escape sequences whole (a half-stripped one could still execute) and leave a failed sequence's bytes behind (visible text must survive).
pub fn strip_terminal_controls(text: &str) -> String {
    strip_terminal_impl(text, false)
}

/// The marker left where [`strip_terminal_controls_marked`] removed
/// characters: an ellipsis, one per run of removed characters, so a
/// reader of the text output can tell that something was there.
pub const STRIP_MARKER: char = '\u{2026}';

/// Like [`strip_terminal_controls`], but one [`STRIP_MARKER`] per run of removed characters (a whole escape sequence is one run), so a reader can tell something was there; the parse keeps the silent form, so payloads and JSON output never carry the marker and values that round-trip to the server are filed unstripped.
pub fn strip_terminal_controls_marked(text: &str) -> String {
    strip_terminal_impl(text, true)
}

/// One line of untrusted text for a single-line display slot:
/// the shared strip, then every line separator — newline, tab,
/// U+2028, U+2029 — flattened to a space, so one value cannot
/// break the row, header, or plan line it is printed on. The
/// union of the separators the plan text, the table cells, and
/// the file-patch headers each flattened separately, in one
/// place so a new separator is fixed everywhere at once.
pub fn flatten_one_line(text: &str) -> String {
    strip_terminal_controls_marked(text).replace(['\n', '\t', '\u{2028}', '\u{2029}'], " ")
}

/// Accumulates stripper output, collapsing each run of removed content to one [`STRIP_MARKER`] when `marked`.
struct StripSink {
    out: String,
    marked: bool,
    in_removed_run: bool,
}

impl StripSink {
    fn new(text: &str, marked: bool) -> Self {
        Self {
            out: String::with_capacity(text.len()),
            marked,
            in_removed_run: false,
        }
    }

    fn keep(&mut self, c: char) {
        self.out.push(c);
        self.in_removed_run = false;
    }

    /// Record one removed unit; adjacent removals collapse to a single marker.
    fn drop(&mut self) {
        if self.marked && !self.in_removed_run {
            self.out.push(STRIP_MARKER);
        }
        self.in_removed_run = true;
    }

    fn finish(self) -> String {
        self.out
    }
}

fn strip_terminal_impl(text: &str, marked: bool) -> String {
    let mut chars = text.chars().peekable();
    let mut sink = StripSink::new(text, marked);
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.peek() {
                Some('[') => {
                    chars.next();
                    strip_csi(&mut chars, &mut sink);
                }
                Some(']') => {
                    chars.next();
                    strip_osc(&mut chars, &mut sink, true);
                }
                // The two-character rule eats the next character, except a newline, which survives.
                Some('\n') => sink.drop(),
                Some(_) => {
                    chars.next();
                    sink.drop();
                }
                // A lone trailing ESC.
                None => sink.drop(),
            },
            // C1 single-byte forms of CSI and OSC; the C1 OSC has no ESC-ST terminator, so an ESC inside it is payload and the sequence runs to the end of the text.
            '\u{9b}' => strip_csi(&mut chars, &mut sink),
            '\u{9d}' => strip_osc(&mut chars, &mut sink, false),
            c if is_sanitize_stripped(c) => sink.drop(),
            c => sink.keep(c),
        }
    }
    sink.finish()
}

/// Buffer until the final byte, so a non-sequence gives its bytes back and the terminating character survives for the outer loop.
fn strip_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, sink: &mut StripSink) {
    // The introducer is removed, whatever follows — one marker for the run.
    sink.drop();
    let mut kept = String::new();
    while let Some(&c) = chars.peek() {
        match c {
            // Parameter and intermediate bytes: part of the sequence.
            '0'..='9' | ';' | ':' | '<' | '=' | '>' | '?' | ' '..='/' => {
                kept.push(c);
                chars.next();
            }
            // The final byte ends the sequence: it goes, with the bytes it consumed.
            '@'..='~' => {
                chars.next();
                return;
            }
            // Not a CSI after all: the buffered bytes survive.
            _ => {
                rescue(sink, &kept);
                return;
            }
        }
    }
    // Unterminated at the end of the text: the bytes survive.
    rescue(sink, &kept);
}

/// End at the line/text end so one crafted line cannot hide the lines after it; a stray ESC breaks the sequence atomically (payload survives). `esc_st` is false for the C1 OSC, which has no ESC-ST terminator.
fn strip_osc(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    sink: &mut StripSink,
    esc_st: bool,
) {
    // The introducer is removed, whatever follows — one marker for the run.
    sink.drop();
    let mut kept = String::new();
    while let Some(&c) = chars.peek() {
        match c {
            '\x07' | '\u{9c}' => {
                chars.next();
                return;
            }
            '\x1b' if esc_st => {
                chars.next();
                match chars.peek() {
                    Some('\\') => {
                        chars.next();
                        return;
                    }
                    Some('\n') => {
                        // Not an ST: the payload survives, the ESC goes, and the newline survives.
                        rescue(sink, &kept);
                        sink.drop();
                        return;
                    }
                    Some(_) => {
                        // Not an ST: the payload survives, and the two-character rule eats the ESC and the character after it.
                        rescue(sink, &kept);
                        chars.next();
                        sink.drop();
                        return;
                    }
                    // A lone trailing ESC: the payload survives.
                    None => {
                        rescue(sink, &kept);
                        sink.drop();
                        return;
                    }
                }
            }
            // The end of the line terminates the sequence: the payload goes, the newline survives.
            '\n' => return,
            _ => {
                kept.push(c);
                chars.next();
            }
        }
    }
    // The end of the text terminates the sequence: the payload goes.
}

/// The bytes a failed sequence leaves behind, filtered the way the outer loop filters them.
fn rescue(sink: &mut StripSink, kept: &str) {
    for c in kept.chars() {
        if is_sanitize_stripped(c) {
            sink.drop();
        } else {
            sink.keep(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn captured_lines(lines: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        lines.lock().unwrap().clone()
    }

    #[test]
    fn disabled_sink_emits_nothing() {
        let (debug, lines) = Debug::captured(false, false);
        debug.emit("http: GET /test -> 200 in 1ms (attempt 1/4)");
        assert!(captured_lines(&lines).is_empty());
    }

    #[test]
    fn enabled_sink_records_preformed_lines() {
        let (debug, lines) = Debug::captured(true, false);
        debug.emit("http: GET /test -> 200 in 1ms (attempt 1/4)");
        assert_eq!(
            captured_lines(&lines),
            vec!["http: GET /test -> 200 in 1ms (attempt 1/4)".to_string()]
        );
    }

    #[test]
    fn bodies_flag_is_off_without_the_channel() {
        // `--debug-body` implies `--debug` at the CLI layer; the sink
        // itself never prints bodies when the channel is off, even
        // with the bodies flag set.
        let debug = Debug::new(false, true);
        assert!(!debug.bodies_enabled());
        let debug = Debug::new(true, false);
        assert!(!debug.bodies_enabled());
        let debug = Debug::new(true, true);
        assert!(debug.bodies_enabled());
    }

    #[test]
    fn install_is_idempotent() {
        install();
        install();
    }

    #[test]
    fn stderr_logger_rejects_foreign_targets() {
        use log::Log;
        // ureq emits `debug!` records on every request; the backend
        // must drop them, or the first real HTTP command would print
        // ureq's raw lines on every run. A record the logger reports
        // as disabled produces no output, so the assertion is on
        // `enabled()` — and `log()` with the same record is exercised
        // too, to prove the guard holds on that path as well.
        let foreign = log::MetadataBuilder::new()
            .target("ureq")
            .level(log::Level::Debug)
            .build();
        assert!(!StderrLogger.enabled(&foreign));
        let record = log::Record::builder()
            .metadata(foreign)
            .args(format_args!("ureq line"))
            .build();
        LOGGER.log(&record);
        let own = log::MetadataBuilder::new()
            .target(DEBUG_TARGET)
            .level(log::Level::Debug)
            .build();
        assert!(StderrLogger.enabled(&own));
        // Above Debug is out of the channel too.
        let trace = log::MetadataBuilder::new()
            .target(DEBUG_TARGET)
            .level(log::Level::Trace)
            .build();
        assert!(!StderrLogger.enabled(&trace));
    }

    #[test]
    fn redact_body_redacts_credential_attributes() {
        let body =
            r#"<request><auth password="hunter2-fake" token='tok-fake' other="keep"/></request>"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-fake"));
        assert!(!redacted.contains("tok-fake"));
        assert!(redacted.contains(r#"password="[redacted]""#));
        assert!(redacted.contains(r#"token='[redacted]'"#));
        assert!(redacted.contains(r#"other="keep""#));
    }

    #[test]
    fn redact_body_matches_credential_names_case_insensitively() {
        let body = r#"{"Password": "hunter2-fake", "TOKEN": "tok-fake", "Secret": "sec-fake"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-fake"));
        assert!(!redacted.contains("tok-fake"));
        assert!(!redacted.contains("sec-fake"));
        assert!(redacted.contains(r#""Password":"[redacted]""#));
    }

    #[test]
    fn redact_body_leaves_non_credential_attributes_alone() {
        let body = r#"<package name="geectl" project="openSUSE:Factory" />"#;
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_redacts_json_pairs() {
        let body = r#"{"password": "hunter2-fake", "name": "keep"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-fake"));
        assert!(redacted.contains(r#""name":"keep""#));
    }

    #[test]
    fn redact_body_redacts_credential_names_with_suffixes() {
        let body = r#"{"secret_key": "sec-fake", "password_hash": "hash-fake", "token_value": "tok-fake"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("sec-fake"));
        assert!(!redacted.contains("hash-fake"));
        assert!(!redacted.contains("tok-fake"));
    }

    #[test]
    fn redact_body_redacts_credentialed_url_in_element_text() {
        // A credentialed URL in element text has no credential
        // name next to it (`scmsync` is not one): only the URL
        // redaction keeps it out of the preview.
        let body = "<package><scmsync>https://alice:MARKER@github.com/openSUSE/foo#main</scmsync></package>";
        let redacted = redact_body(body);
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(
            redacted.contains("https://github.com/openSUSE/foo#main"),
            "{redacted}"
        );
        // The same span with username `user` redacts too.
        let body = "<package><scmsync>https://user:MARKER@github.com/openSUSE/foo#main</scmsync></package>";
        assert!(!redact_body(body).contains("MARKER"));
        // A URL without userinfo passes through unchanged.
        let plain = "<package><scmsync>https://github.com/openSUSE/foo#main</scmsync></package>";
        assert_eq!(redact_body(plain), plain);
    }

    #[test]
    fn redact_body_redacts_element_text() {
        let body = "<auth><password>hunter2-fake</password><user>tom</user></auth>";
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-fake"));
        assert!(!redacted.contains(">tom<"));
        assert!(redacted.contains("<password>[redacted]</password>"));
        assert!(redacted.contains("<user>[redacted]</user>"));
    }

    #[test]
    fn redact_body_redacts_namespaced_element_text() {
        let body = "<ns:password>hunter2-fake</ns:password>";
        assert_eq!(redact_body(body), "<ns:password>[redacted]</ns:password>");
    }

    #[test]
    fn redact_body_redacts_yaml_and_unquoted_forms() {
        let body = "password: hunter2-fake
token=hunter2-fake2
name: keep";
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-fake"));
        assert!(redacted.contains("name: keep"));
    }

    #[test]
    fn redact_body_redacts_authorization_values() {
        let body = "Authorization: Basic dXNlcjpwYXNzZmFrZQ==
Host: api.opensuse.org";
        let redacted = redact_body(body);
        assert!(!redacted.contains("dXNlcjpwYXNzZmFrZQ=="));
        assert!(redacted.contains("Authorization: [redacted]"));
        assert!(redacted.contains("Host: api.opensuse.org"));
    }

    #[test]
    fn redact_body_redacts_every_cookie_pair() {
        // A bare Cookie/Set-Cookie value is `;`-separated
        // pairs: redacting only the first pair would leave a
        // later session cookie in the preview.
        let body = "Cookie: pref=dark; openSUSE_session=sess-fake\n\
                    Set-Cookie: openSUSE_session=sess-fake2; Path=/; HttpOnly\n\
                    Host: api.opensuse.org";
        let redacted = redact_body(body);
        assert!(!redacted.contains("sess-fake"), "{redacted}");
        assert!(redacted.contains("Cookie: [redacted]"), "{redacted}");
        assert!(redacted.contains("Set-Cookie: [redacted]"), "{redacted}");
        assert!(redacted.contains("Host: api.opensuse.org"), "{redacted}");
        // The quoted-name shape with an unquoted value scans
        // the pairs too.
        let redacted = redact_body(r#""cookie": pref=dark; openSUSE_session=sess-fake3"#);
        assert!(!redacted.contains("sess-fake3"), "{redacted}");
        // Structural characters inside a pair value (a quoted
        // cookie-value, `&`, a comma joining two Set-Cookie
        // headers) do not end the scan: later pairs redact.
        for body in [
            "Cookie: id=\"quoted-fake\"; openSUSE_session=sess-fake4",
            "Cookie: pref=a&b; openSUSE_session=sess-fake5",
            "Set-Cookie: pref=dark; Path=/, openSUSE_session=sess-fake6; Path=/",
            "Cookie: \"quoted-fake\"; openSUSE_session=sess-fake7",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("fake"), "{body} -> {redacted}");
        }
        // An empty cookie value does not take the next line.
        let redacted = redact_body("Cookie: \nHost: api.opensuse.org");
        assert!(redacted.contains("Host: api.opensuse.org"), "{redacted}");
        // A value split onto the next line still redacts when
        // it is quoted or an indented continuation, for cookie
        // and authorization names alike.
        for body in [
            "\"cookie\":\n \"a=1; openSUSE_session=sess-fake8\"",
            "Cookie:\n openSUSE_session=sess-fake9",
            "Authorization:\n Bearer sess-fake10",
            "\"authorization\":\n \"Bearer sess-fake11\"",
            "Cookie: \"\"; openSUSE_session=sess-fake12",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("fake"), "{body} -> {redacted}");
        }
    }

    #[test]
    fn redact_body_redacts_username_values() {
        let body = r#"{"username": "tom-fake", "user_name": "tom-fake2"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("tom-fake"));
        assert!(redacted.contains(r#""username":"[redacted]""#));
    }

    #[test]
    fn redact_body_redacts_api_key_and_session_id_forms() {
        let body = r#"{"api key": "key-fake", "api_key": "key-fake2", "session id": "sess-fake"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("key-fake"));
        assert!(!redacted.contains("sess-fake"));
    }

    #[test]
    fn redact_body_redacts_pwd_and_sessionid_stems_not_pass() {
        let body = r#"{"pwd": "pw-fake", "sessionid": "sess-fake", "pass": "keep"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("pw-fake"));
        assert!(!redacted.contains("sess-fake"));
        assert!(redacted.contains(r#""pass":"keep""#));
    }

    #[test]
    fn redact_body_redacts_access_key_and_private_key_values() {
        let body = r#"{"access-key": "ak-fake", "private-key": "pk-fake"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("ak-fake"));
        assert!(!redacted.contains("pk-fake"));
    }

    #[test]
    fn redact_body_leaves_author_names_alone() {
        let body = "<author>Tom Chvatal</author>";
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_scans_a_long_word_in_linear_time() {
        // Rescanning a word from each of its bytes made this take hours.
        let word = "a".repeat(1_000_000);
        assert_eq!(redact_body(&word), word);
        assert_eq!(
            redact_body(&format!("{word} token=secret")),
            format!("{word} token=[redacted]")
        );
    }

    #[test]
    fn redact_body_leaves_bare_prose_alone() {
        let body = "the password policy is strict and the token system is new";
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_redacts_credential_values_across_newlines() {
        let body = "{\"password\": \"hunter2-\nfake\"}";
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-"));
        assert!(redacted.contains(r#""password": "[redacted]""#));
    }

    #[test]
    fn redact_body_redacts_bare_value_split_at_angle_bracket() {
        let body = "password=hunter2-fake<br/>next: keep";
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-fake"));
        assert!(redacted.contains("next: keep"));
    }

    #[test]
    fn redact_body_redacts_unquoted_json_scalars() {
        let body = r#"{"token": tok-fake, "name": "keep"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("tok-fake"));
        assert!(redacted.contains(r#""name": "keep""#));
    }

    #[test]
    fn redact_body_redacts_dot_separated_credential_names() {
        let body = r#"{"api.key": "key-fake", "session.id": "sess-fake"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("key-fake"));
        assert!(!redacted.contains("sess-fake"));
        assert_eq!(redact_body("api.key=key-fake"), "api.key=[redacted]");
        assert_eq!(
            redact_body("<session.id>sess-fake</session.id>"),
            "<session.id>[redacted]</session.id>"
        );
    }

    #[test]
    fn redact_body_redacts_single_quoted_keys() {
        let body = "{'password': 'hunter2-fake', 'name': 'keep'}";
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-fake"));
        assert!(redacted.contains("'name': 'keep'"));
    }

    #[test]
    fn redact_body_redacts_element_text_with_space_before_close() {
        assert_eq!(
            redact_body("<password >hunter2-fake</password>"),
            "<password >[redacted]</password>"
        );
    }

    #[test]
    fn redact_body_redacts_token_element_with_name_attribute() {
        // The exact create-token response body: the secret must not
        // reach the `--debug-body` channel, while the id stays.
        let body = "<status code=\"ok\"><data name=\"token\">tok-fake-179</data><data name=\"id\">1</data></status>";
        let redacted = redact_body(body);
        assert!(!redacted.contains("tok-fake-179"));
        assert!(redacted.contains("<data name=\"token\">[redacted]</data>"));
        assert!(redacted.contains("<data name=\"id\">1</data>"));
    }

    #[test]
    fn redact_body_leaves_element_text_with_non_credential_name_attribute_alone() {
        let body = "<data name=\"id\">1</data><data name=\"project\">test:factory</data>";
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_redacts_structured_json_credential_values() {
        // A structured value under a credential key is still the
        // credential: array, object, and number forms redact whole.
        for body in [
            r#"{"token": ["tok-fake"], "name": ["keep"]}"#,
            r#"{"token": {"value": "tok-fake"}}"#,
            r#"{"token": 12345678}"#,
            r#"{"outer": [{"password": "hunter2-fake"}]}"#,
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("tok-fake"), "{body} -> {redacted}");
            assert!(!redacted.contains("hunter2-fake"), "{body} -> {redacted}");
            assert!(!redacted.contains("12345678"), "{body} -> {redacted}");
        }
        let redacted = redact_body(r#"{"token": ["tok-fake"], "name": ["keep"]}"#);
        assert!(redacted.contains(r#""name":["keep"]"#), "{redacted}");
    }

    #[test]
    fn redact_body_redacts_escaped_json_credential_keys() {
        // The parser decodes the key before the name check, so an
        // escaped spelling cannot smuggle the value past.
        let body = r#"{"tok\u0065n": "tok-fake", "name": "keep"}"#;
        let redacted = redact_body(body);
        assert!(!redacted.contains("tok-fake"), "{redacted}");
        assert!(redacted.contains(r#""name":"keep""#), "{redacted}");
    }

    #[test]
    fn redact_body_redacts_cdata_and_nested_element_text() {
        for body in [
            "<password><![CDATA[hunter2-fake]]></password>",
            "<password><value>hunter2-fake</value></password>",
            r#"<password id="1">hunter2-fake</password>"#,
            r#"<data name="tok&#101;n">tok-fake</data>"#,
            r#"<data name="token" id="1">tok-fake</data>"#,
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("hunter2-fake"), "{body} -> {redacted}");
            assert!(!redacted.contains("tok-fake"), "{body} -> {redacted}");
        }
        // Non-credential XML passes through byte-identical.
        let body =
            r#"<package name="geectl"><title>Keep</title><data name="id">1</data></package>"#;
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_redacts_xml_character_data_assignments() {
        // Character data, comments, and mismatched closes are not
        // credential elements, but must not carry a credential
        // past the parser path either.
        for body in [
            "<summary>token=tok-fake refused</summary>",
            "<!-- <password>hunter2-fake</password> --><status code=\"ok\"/>",
            "<a><password>hunter2-fake</a>",
            "<summary><![CDATA[token=tok-fake]]></summary>",
            r#"<a href="x?token=tok-fake">keep</a>"#,
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("tok-fake"), "{body} -> {redacted}");
            assert!(!redacted.contains("hunter2-fake"), "{body} -> {redacted}");
        }
    }

    #[test]
    fn redact_body_redacts_malformed_xml_credential_content() {
        // Malformed markup must not discard the spans already
        // collected: an unmatched end tag, an element left open
        // at EOF, a malformed tag, or a parse error in the tail
        // still masks the credential content.
        for body in [
            r#"<password id="1">MARKERvalue123</password></stray>"#,
            r#"<password id="1">MARKERvalue123"#,
            r#"</stray><password id="1">MARKERvalue123</password>"#,
            r#"<status>ok</status></stray><password id="1">MARKERvalue123</password>"#,
            r#"<status><password id="1">MARKERvalue123</password>"#,
            r#"<status><password>MARKERvalue123"#,
            r#"<password id="1">MARKERvalue123<"#,
            r#"<password id="1">MARKERvalue123<broken"#,
            r#"<password id="1>MARKERvalue123"#,
            r#"<password id=1>MARKERvalue123</password>"#,
            r#"<password id>MARKERvalue123</password>"#,
            r#"<data name="token" broken>MARKERvalue123</data>"#,
            r#"<data broken name="token">MARKERvalue123</data>"#,
            r#"<data name="tok&#xZZ;en">MARKERvalue123</data>"#,
            r#"<password id="1"><value>MARKERvalue123</value>"#,
            r#"<password id="1"><![CDATA[MARKERvalue123]]>"#,
            r#"<?xml token="MARKERvalue123"?><status>ok</status>"#,
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        // Non-credential content around the malformation stays.
        let redacted = redact_body(r#"<status>ok</status><password id="1">MARKERvalue123"#);
        assert!(redacted.contains("ok"), "{redacted}");
        let body = r#"<package name="geectl"><title>Keep</title>"#;
        assert_eq!(redact_body(body), body);
        let body = "<status>ok</status></stray>";
        assert_eq!(redact_body(body), body);
        let body = "<3 hearts and keep";
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_redacts_credential_elements_in_prose() {
        // A credential element embedded in prose goes through the
        // name scan, which must judge it as the parser path does:
        // attributes on the tag, a malformed tag, nested markup,
        // and an entity-spelled `name` attribute all still mask
        // the content.
        for body in [
            r#"error <password id="1">MARKERvalue123</password> end"#,
            r#"error <password id="1">MARKERvalue123"#,
            r#"error <password id=1>MARKERvalue123</password> end"#,
            r#"error <password id>MARKERvalue123</password> end"#,
            r#"error <password id="1>MARKERvalue123"#,
            r#"error <password><value>MARKERvalue123</value></password> end"#,
            r#"error <password><value>ok</value>MARKERvalue123 keep"#,
            r#"error <data name="token" broken>MARKERvalue123</data> end"#,
            r#"error <data broken name="token">MARKERvalue123</data> end"#,
            r#"error <data name="tok&#101;n">MARKERvalue123</data> end"#,
            r#"error <data name=token>MARKERvalue123</data> end"#,
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        let redacted = redact_body(r#"error <password id="1">MARKERvalue123</password> end"#);
        assert!(redacted.contains("end"), "{redacted}");
        let body = r#"error <data name="id">1</data> end"#;
        assert_eq!(redact_body(body), body);
        let body = r#"error <package name="geectl">keep</package> end"#;
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_redacts_malformed_structured_assignments() {
        // A structured credential value in a body no parser
        // claims (truncated JSON, a flow sequence) redacts whole,
        // as does an unterminated quoted value.
        for body in [
            r#"{"token": ["MARKERvalue123"]"#,
            r#"{"token": {"value": "MARKERvalue123"}"#,
            r#"{"name": "keep", "token": ["MARKERvalue123"],}"#,
            r#"{"token": "MARKERvalue123}"#,
            "token: [MARKERvalue123, other] and keep",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        let redacted = redact_body("token: [MARKERvalue123, other] and keep");
        assert!(redacted.contains("keep"), "{redacted}");
    }

    #[test]
    fn redact_body_redacts_form_encoded_credential_names() {
        let redacted = redact_body("tok%65n=tok-fake&name=keep");
        assert!(!redacted.contains("tok-fake"), "{redacted}");
        assert!(redacted.contains("name=keep"), "{redacted}");
    }

    #[test]
    fn redact_body_redacts_form_encoded_credential_values() {
        // A neutral field can carry an encoded credential: the
        // decoded value gets the URL and credential-shape checks,
        // not only the name scan, before the pair is kept.
        for body in [
            "next=https%3A%2F%2Falice%3AMARKERpw%40host.example%2Fx&name=keep",
            "next=Bearer+MARKERvalue123&name=keep",
            "next=Bearer%20MARKERvalue123&name=keep",
            "next=https%253A%252F%252Falice%253AMARKERpw%2540host.example%252Fx&name=keep",
            "next=https%3A%2F%2Fhost.example%2Fx%3Ftoken%3DMARKERvalue123&name=keep",
            "tok%2565n=MARKERvalue123&name=keep",
            "next=ghp%5FMARKERvalue1234567890abcd&name=keep",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
            assert!(redacted.contains("name=keep"), "{body} -> {redacted}");
        }
        // An encoded value with no credential in it passes through.
        let body = "next=https%3A%2F%2Fhost.example%2Fhome&name=keep";
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_redacts_encoded_values_in_other_shapes() {
        // The same encoded credential in a JSON string, XML text
        // or attribute, or prose: no shape keeps it verbatim.
        for body in [
            r#"{"next":"https%3A%2F%2Fuser%3AMARKERpw%40host.example%2Fx","name":"keep"}"#,
            r#"{"next":"Bearer%20MARKERvalue123","name":"keep"}"#,
            "<next>https%3A%2F%2Fuser%3AMARKERpw%40host.example%2Fx</next>",
            r#"<a href="Bearer%20MARKERvalue123">keep</a>"#,
            "<next>Bearer&#32;MARKERvalue123</next>",
            "<next>Bearer&#x20;MARKERvalue123</next>",
            "<next>tok&#101;n=MARKERvalue123</next>",
            "<next>Bearer <![CDATA[MARKERvalue123]]></next>",
            "see https%3A%2F%2Fuser%3AMARKERpw%40host.example/x end",
            "see Bearer%20MARKERvalue123 end",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        // Character data with a literal assignment keeps its
        // surrounding text; only the value goes.
        let redacted = redact_body("<summary>token=MARKERvalue123 and more</summary>");
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(redacted.contains("and more"), "{redacted}");
        let redacted = redact_body(r#"{"next":"https%3A%2F%2Fhost.example%2Fhome","name":"keep"}"#);
        assert!(redacted.contains("keep"), "{redacted}");
        assert!(redacted.contains("host.example"), "{redacted}");
    }

    #[test]
    fn redact_body_redacts_xml_credentials_split_across_transparent_markup() {
        // Transparent markup (comment, processing instruction, empty
        // or child element) does not split the element's text for a
        // reader, so it must not split the credential check either:
        // the frame's concatenated text is judged as one value.
        for body in [
            "<next>Bearer <!--x-->MARKERvalue123</next>",
            "<next>Bearer<?x y?>MARKERvalue123</next>",
            "<next>Bearer <b/>MARKERvalue123</next>",
            r#"<next>Bearer <b id="1"/>MARKERvalue123</next>"#,
            "<next>Bearer <b></b>MARKERvalue123</next>",
            "<next>Bearer <b>MARKERvalue123</b></next>",
            "<next><b>Bearer </b>MARKERvalue123</next>",
            "<next>Bearer <![CDATA[ ]]><!--x-->MARKERvalue123</next>",
            "<next>tok<!--x-->en=MARKERvalue123</next>",
            "<next>ghp_<!--x-->MARKERvalue1234567890abcd</next>",
            "<next>Bearer<!--x-->MARKERvalue123</next>",
            "<next><a>Keep</a><b>Bearer </b>MARKERvalue123</next>",
            r#"<next title="Bearer ">MARKERvalue123</next>"#,
            r#"<a x="Bearer " y="MARKERvalue123">keep</a>"#,
            r#"<a x="Bearer " y="MARKERvalue123"/>"#,
            "<next>Bearer <!--MARKERvalue123--></next>",
            "<next>Bearer <?x MARKERvalue123?></next>",
            "<a/>Bearer <!--x-->MARKERvalue123<b/>",
            "<next>Bearer <b title=\"MARKERvalue123\"/></next>",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        // An unknown entity stands for whatever its (redacted)
        // DOCTYPE declares, so both readings are judged.
        let body = "<!DOCTYPE x [<!ENTITY foo \" \">]><next>Bearer&foo;MARKERvalue123</next>";
        assert!(
            !redact_body(body).contains("MARKER"),
            "{}",
            redact_body(body)
        );
        let body = "<next>tok&foo;en=MARKERvalue123</next>";
        assert!(
            !redact_body(body).contains("MARKER"),
            "{}",
            redact_body(body)
        );
        // Malformed markup must not discard completed redaction
        // spans or open credential content: an unmatched end tag,
        // an element left open at the end of the body, a malformed
        // attribute, and unterminated comment or CDATA sections
        // all fail closed.
        for body in [
            r#"<password id="1">MARKERvalue123</password></stray>"#,
            r#"<password id="1">MARKERvalue123"#,
            "<password>MARKERvalue123</stray>",
            "<next>Bearer </stray>MARKERvalue123</next>",
            "<password id=>MARKERvalue123</password>",
            "<next>Bearer <!-- MARKERvalue123</next>",
            "<next>Bearer <![CDATA[MARKERvalue123</next>",
            "<a><password>MARKERvalue123</a></stray>",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        // Benign split prose and benign structured XML keep content.
        let body = "<p>the <b>bearer</b> token expired</p>";
        assert_eq!(redact_body(body), body);
        let body =
            r#"<package name="geectl"><title>Keep</title><data name="id">1</data></package>"#;
        assert_eq!(redact_body(body), body);
        // A partial value redacted in one segment continues into
        // the next: the continuation must not leak.
        for body in [
            "<next>Authorization: Bearer <!--x-->MARKERvalue123</next>",
            "<next>token=partial<!--x-->MARKERvalue123</next>",
            "<next>Bearer abcdefgh<!--x-->MARKERvalue123</next>",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
    }

    #[test]
    fn redact_body_redacts_credentials_split_across_structured_segments() {
        // The same per-segment gap in the other structured shapes:
        // JSON string segments and argv words are judged joined,
        // not only one by one.
        for body in [
            r#"{"next":["Bearer ","MARKERvalue123"],"name":"keep"}"#,
            r#"{"a":"Bearer ","b":"MARKERvalue123"}"#,
            r#"{"Bearer ":"MARKERvalue123"}"#,
            "see Bearer <!--x-->MARKERvalue123 end",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        let args: Vec<String> = ["Bearer", "MARKERvalue123"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(!mask_argv(&args).join(" ").contains("MARKER"));
        // Benign structured content keeps its shape.
        let body = r#"{"name":"keep","title":"Bearer token expired"}"#;
        assert!(redact_body(body).contains("keep"), "{}", redact_body(body));
    }

    #[test]
    fn redact_body_fails_closed_on_unresolvable_entity_names() {
        // An unknown entity inside or against a name makes the
        // name unresolvable: its expansion is whatever the
        // (redacted) DOCTYPE declared, so every name position
        // fails closed instead of judging only the empty and
        // space readings.
        for body in [
            "<!DOCTYPE data [<!ENTITY foo \"e\">]><data name=\"tok&foo;n\">MARKERvalue123</data>",
            "<!DOCTYPE data [<!ENTITY foo \"e\">]><data name=\"tok&foo;n\">MARKERvalue123",
            r#"<data name="t&foo;ken">MARKERvalue123</data>"#,
            r#"<data name="passwo&foo;d">MARKERvalue123</data>"#,
            r#"<data name="t&foo;k&bar;n">MARKERvalue123</data>"#,
            r#"<root><data name="tok&foo;n">MARKERvalue123</data></root>"#,
            r#"see <data name="tok&foo;n">MARKERvalue123</data> end"#,
            r#"see <data name="tok&foo;n">MARKERvalue123"#,
            r#"<data tok&foo;en="MARKERvalue123">keep</data>"#,
            r#"see <data tok&foo;en="MARKERvalue123">keep</data> end"#,
            "<tok&foo;en>MARKERvalue123</tok&foo;en>",
            "see <tok&foo;en>MARKERvalue123</tok&foo;en> end",
            "<tok&foo;en>MARKERvalue123",
            "tok&foo;n=MARKERvalue123",
            "tok&foo;n = MARKERvalue123",
            "Authoriz&foo;tion: Bearer MARKERvalue123",
            r#""tok&foo;n": "MARKERvalue123""#,
            "&foo;token=MARKERvalue123",
            "&foo;token = MARKERvalue123",
            "<next>tok&foo;n=MARKERvalue123</next>",
            r#"<a title="tok&foo;n=MARKERvalue123">keep</a>"#,
            "<next><!-- tok&foo;n=MARKERvalue123 --></next>",
            "<next><?x tok&foo;n=MARKERvalue123?></next>",
            "next=tok&foo;n=MARKERvalue123&name=keep",
            "tok&foo;n=MARKERvalue123&name=keep",
            r#"{"next":"tok&foo;n=MARKERvalue123","name":"keep"}"#,
            r#"{"tok&foo;n":"MARKERvalue123","name":"keep"}"#,
            "key gh&foo;_MARKERvalue1234567890abcd leaked",
            "<next>gh&foo;_MARKERvalue1234567890abcd</next>",
            r#"{"next":"gh&foo;_MARKERvalue1234567890abcd"}"#,
            "Bear&foo;r MARKERvalue123",
            "<next>Bear&foo;r MARKERvalue123</next>",
            r#"{"next":"Bear&foo;r MARKERvalue123"}"#,
            r#"<token a="MARKERvalue123">keep</token>"#,
            r#"<data name="token" a="MARKERvalue123">keep</data>"#,
            r#"<token a="MARKERvalue123"/>"#,
            r#"see <token a="MARKERvalue123">keep</token> end"#,
            r#"see <token a="MARKERvalue123"/> end"#,
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        for args in [
            vec!["--tok&foo;n", "MARKERvalue123"],
            vec!["Bear&foo;r", "MARKERvalue123"],
        ] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            assert!(!mask_argv(&args).join(" ").contains("MARKER"), "{args:?}");
        }
        // Benign content with no unresolvable name keeps its shape.
        for body in [
            "<p>fish &amp; chips</p>",
            "hello &foo; chips",
            r#"<data name="content">keep</data>"#,
            r#"{"name":"keep","title":"hello world"}"#,
        ] {
            let redacted = redact_body(body);
            assert!(
                redacted.contains("chips") || redacted.contains("keep"),
                "{body} -> {redacted}"
            );
        }
    }

    #[test]
    fn credential_names_judge_canonically_on_every_surface() {
        // One shared stem table and canonical name judge:
        // credential/passphrase/signature and the bare scheme
        // names are stems, and a name spelled through an
        // entity, an escape, percent-encoding, or a zero-width
        // split reads as the name it spells, on every
        // surface.
        for body in [
            "credential=MARKERvalue123",
            "passphrase=MARKERvalue123",
            "signature=MARKERvalue123",
            "bearer=MARKERvalue123",
            "basic=MARKERvalue123",
            r#"{"credential":"MARKERvalue123"}"#,
            r#"{"passphrase":"MARKERvalue123"}"#,
            r#"{"signature":"MARKERvalue123"}"#,
            "<credential>MARKERvalue123</credential>",
            r#"<x credential="MARKERvalue123"/>"#,
            r#"<data name="credential">MARKERvalue123</data>"#,
            "credential=MARKERvalue123&x=1",
            "https://example.org/?credential=MARKERvalue123",
            "pass&#119;ord=MARKERvalue123",
            r#""pass&#119;ord": "MARKERvalue123""#,
            r#"{"pass&#119;ord":"MARKERvalue123"}"#,
            "<pass&#119;ord>MARKERvalue123</pass&#119;ord>",
            r#"<x pass&#119;ord="MARKERvalue123"/>"#,
            r#"<data name="pass&#119;ord">MARKERvalue123</data>"#,
            r#"<data na&#109;e="token">MARKERvalue123</data>"#,
            "https://example.org/?pass&#119;ord=MARKERvalue123",
            "pass&#119;ord=MARKERvalue123&x=1",
            "pass\u{200b}word=MARKERvalue123",
            "\"pass\u{200b}word\": \"MARKERvalue123\"",
            "{\"pass\u{200b}word\":\"MARKERvalue123\"}",
            "<pass\u{200b}word>MARKERvalue123</pass\u{200b}word>",
            "<x pass\u{200b}word=\"MARKERvalue123\"/>",
            "<data name=\"pass\u{200b}word\">MARKERvalue123</data>",
            "https://example.org/?pass\u{200b}word=MARKERvalue123",
            r"tok\u0065n=MARKERvalue123",
            r#""tok\u0065n": "MARKERvalue123""#,
            "pass%77ord=MARKERvalue123",
            "Bear&#101;r MARKERvalue123",
            "Bear\u{200b}er MARKERvalue123",
            "Bearer:MARKERvalue123",
            "Bearer=MARKERvalue123",
            "Bearer\u{a0}MARKERvalue123",
            "\"Bearer\" MARKERvalue123",
            "key gh&#112;_MARKERvalue1234567890abcd leaked",
            "key gh\u{200b}p_MARKERvalue1234567890abcd leaked",
            "%a\u{e9} hello",
            "pass%a\u{e9}word=keep",
            r"\u0070\u0061\u0073\u0073\u0077\u006f\u0072\u0064=MARKERvalue123",
            r"\x70\x61\x73\x73\x77\x6f\x72\x64=MARKERvalue123",
            "&#66;&#101;&#97;&#114;&#101;&#114; MARKERvalue123",
            "%42%65%61%72%65%72 MARKERvalue123",
            r"\u0042\u0065\u0061\u0072\u0065\u0072 MARKERvalue123",
            "https://h.example/?x=1&amp;token=MARKERvalue123",
            "https://h.example/?x=1;token=MARKERvalue123",
            "https://h.example/#x=1;token=MARKERvalue123",
            "pass\u{e0100}word=MARKERvalue123",
            "{\"pass\u{e0100}word\":\"MARKERvalue123\"}",
            "\u{ff22}\u{ff45}\u{ff41}\u{ff52}\u{ff45}\u{ff52} MARKERvalue123",
            "pass word=MARKERvalue123",
            "pass+word=MARKERvalue123",
            "Bearer\u{200b}MARKERvalue123",
            "Bearer-MARKERvalue123",
            "Digest MARKERvalue123",
            "Authorization: Digest username=x, response=MARKERvalue123",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        for args in [
            vec!["--credential", "MARKERvalue123"],
            vec!["--passphrase=MARKERvalue123"],
            vec!["--signature", "MARKERvalue123"],
            vec!["--pass&#119;ord=MARKERvalue123"],
            vec!["--pass\u{200b}word", "MARKERvalue123"],
        ] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            assert!(!mask_argv(&args).join(" ").contains("MARKER"), "{args:?}");
        }
        assert!(redact_body("%a\u{e9} hello").contains("hello"));
        // Benign names and prose keep their shape.
        for body in [
            r#"{"name":"keep","title":"hello world"}"#,
            "<p>fish &amp; chips</p>",
            "the bearer token expired and the basic auth failed",
        ] {
            let redacted = redact_body(body);
            assert!(
                redacted.contains("keep")
                    || redacted.contains("chips")
                    || redacted.contains("expired"),
                "{body} -> {redacted}"
            );
        }
    }

    #[test]
    fn redact_body_judges_split_credentials_in_reverse_order() {
        // A credential split across segments leaks piece by
        // piece in either order: the value segment preceding
        // its scheme or name segment is judged joined reversed
        // as well as forward.
        for body in [
            r#"<next a="MARKERvalue123">Bearer</next>"#,
            "<next><b>MARKERvalue123</b>Bearer</next>",
            "<next>MARKERvalue123<b>Bearer</b></next>",
            "<next>MARKERvalue123<!--x-->Bearer</next>",
            r#"["MARKERvalue123","Bearer"]"#,
            r#"{"a":"MARKERvalue123","b":"Bearer"}"#,
            "MARKERvalue123<!--x-->Bearer",
            r#"["MARKERvalue123","token="]"#,
            r#"{"a":"MARKERvalue123","b":"token="}"#,
            "MARKERvalue123<!--x-->token=",
            r#"<next a="MARKERvalue123">token=</next>"#,
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        for args in [
            vec!["MARKERvalue123", "Bearer"],
            vec!["MARKERvalue123", "--token="],
        ] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            assert!(!mask_argv(&args).join(" ").contains("MARKER"), "{args:?}");
        }
        // Benign reversed prose keeps content.
        let body = r#"["expired","Bearer"]"#;
        assert!(
            redact_body(body).contains("expired"),
            "{}",
            redact_body(body)
        );
        let args: Vec<String> = ["expired", "Bearer"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(mask_argv(&args).join(" ").contains("expired"));
    }

    #[test]
    fn redact_body_bounds_nested_encoding_peeling() {
        // Peeling is capped and fails closed past the cap: a deeply
        // nested encoding redacts in bounded time instead of
        // costing a full scan per layer.
        let mut nested = "Bearer%20MARKERvalue123".to_string();
        for _ in 0..4000 {
            nested = nested.replace('%', "%25");
        }
        let body = format!("next={nested}&name=keep");
        let start = std::time::Instant::now();
        let redacted = redact_body(&body);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(redacted.contains("name=keep"), "{redacted}");
        // A benign value nested past the cap still redacts: past
        // the cap the layers are not peeled, so the value is not
        // proven benign.
        let mut nested = "hello%20world".to_string();
        for _ in 0..20 {
            nested = nested.replace('%', "%25");
        }
        let redacted = redact_body(&format!("next={nested}&name=keep"));
        assert!(!redacted.contains("hello"), "{redacted}");
        assert!(redacted.contains("name=keep"), "{redacted}");
        // A nested-encoded credentialed URL in prose is bounded
        // the same way through the URL sanitizer.
        let mut nested = "https%3A%2F%2Fuser%3AMARKERpw%40host.example%2Fx".to_string();
        for _ in 0..2000 {
            nested = nested.replace('%', "%25");
        }
        let start = std::time::Instant::now();
        let redacted = redact_body(&format!("see https://host.example/r/{nested} end"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert!(!redacted.contains("MARKER"), "{redacted}");
    }

    #[test]
    fn mask_argv_masks_encoded_credential_values() {
        let args: Vec<String> = [
            "--next=https%3A%2F%2Fuser%3AMARKERpw%40host.example/x",
            "Bearer%20MARKERvalue123",
            "--next=https%3A%2F%2Fhost.example%2Fhome",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let masked = mask_argv(&args).join(" ");
        assert!(!masked.contains("MARKER"), "{masked}");
        assert!(masked.contains("host.example%2Fhome"), "{masked}");
    }

    #[test]
    fn redact_body_redacts_bare_credential_shapes() {
        // A credential shape with no name next to it still redacts:
        // auth schemes, known token prefixes, a PEM block.
        for body in [
            "the server said Bearer abcdef0123456789fake was refused",
            "Basic dXNlcjpwYXNzZmFrZQ== was refused",
            "key ghp_0123456789abcdefghijFAKE leaked",
            "key github_pat_0123456789abcdefghijFAKE leaked",
            "key glpat-0123456789abcdefghij leaked",
            "-----BEGIN PRIVATE KEY-----\nMIIBfakefakefake\n-----END PRIVATE KEY-----",
        ] {
            let redacted = redact_body(body);
            for secret in [
                "abcdef0123456789fake",
                "dXNlcjpwYXNzZmFrZQ==",
                "ghp_0123456789abcdefghijFAKE",
                "github_pat_0123456789abcdefghijFAKE",
                "glpat-0123456789abcdefghij",
                "MIIBfakefakefake",
            ] {
                assert!(!redacted.contains(secret), "{body} -> {redacted}");
            }
        }
        // Ordinary prose naming the concepts passes through.
        let body = "the bearer token expired and the basic auth failed";
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_body_redacts_unterminated_quoted_values() {
        let redacted = redact_body(r#"password="hunter2-fake"#);
        assert!(!redacted.contains("hunter2-fake"), "{redacted}");
    }

    #[test]
    fn redact_body_leaves_empty_credential_values_alone() {
        let body = r#"{"password": "", "token": "tok-fake"}"#;
        let redacted = redact_body(body);
        assert!(redacted.contains(r#""password":"""#));
        assert!(!redacted.contains("tok-fake"));
    }

    #[test]
    fn body_preview_passes_short_bodies_through() {
        assert_eq!(format_body_preview("hello"), "hello");
    }

    #[test]
    fn body_preview_truncates_long_bodies_with_a_marker() {
        let body = "x".repeat(DEBUG_BODY_CAP + 100);
        let preview = format_body_preview(&body);
        assert!(preview.starts_with(&"x".repeat(DEBUG_BODY_CAP)));
        assert!(preview.contains(&format!(
            "[truncated, {} bytes total]",
            DEBUG_BODY_CAP + 100
        )));
    }

    #[test]
    fn body_preview_truncates_at_a_character_boundary() {
        // A multi-byte character straddling the cap must not split:
        // the preview stays valid UTF-8 and the marker still names
        // the total. The leading `a` puts the cap inside a
        // two-byte character (a boundary at every odd byte).
        let body = format!("a{}", "é".repeat(DEBUG_BODY_CAP));
        let preview = format_body_preview(&body);
        assert!(preview.contains("[truncated, 4097 bytes total]"));
        // The cap (2048) falls inside a two-byte character, so the
        // preview backs off to 2047 bytes: `a` plus 1023 whole `é`s.
        assert_eq!(preview.matches('é').count(), 1023);
    }

    #[test]
    fn strip_terminal_controls_removes_escapes_and_bidi_marks() {
        // The stripper is a pure function: escape sequences are
        // consumed whole, control characters (except tab and
        // newline) and bidirectional / format characters are
        // removed, everything else survives.
        assert_eq!(strip_terminal_controls("a\u{1b}[2Jb"), "ab");
        assert_eq!(strip_terminal_controls("a\u{1b}]0;title\u{7}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{9b}31mb"), "ab");
        assert_eq!(strip_terminal_controls("a\u{7}b"), "ab");
        assert_eq!(strip_terminal_controls("a\rb"), "ab");
        assert_eq!(strip_terminal_controls("a\nb"), "a\nb");
        assert_eq!(strip_terminal_controls("a\tb"), "a\tb");
        assert_eq!(strip_terminal_controls("a\u{061c}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{200e}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{200f}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{202a}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{202e}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{2066}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{2069}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{feff}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{200b}b"), "ab");
        assert_eq!(strip_terminal_controls("a\u{e0001}b"), "ab");
        // A lone ESC eats one character.
        assert_eq!(strip_terminal_controls("a\u{1b}Xb"), "ab");
    }

    #[test]
    fn strip_terminal_controls_marked_leaves_a_marker_per_removed_run() {
        // The marked form removes the same characters, leaving one
        // ellipsis per run of removed characters: a lone removal
        // marks once, adjacent removals collapse to one marker, and
        // a clean string carries no marker at all. A whole escape
        // sequence is one run. Newlines and tabs survive.
        assert_eq!(strip_terminal_controls_marked("a\u{1b}[2Jb"), "a…b");
        assert_eq!(
            strip_terminal_controls_marked("a\u{1b}]0;title\u{7}b"),
            "a…b"
        );
        assert_eq!(strip_terminal_controls_marked("a\u{9b}31mb"), "a…b");
        assert_eq!(strip_terminal_controls_marked("a\u{7}b"), "a…b");
        assert_eq!(strip_terminal_controls_marked("a\rb"), "a…b");
        assert_eq!(strip_terminal_controls_marked("a\nb"), "a\nb");
        assert_eq!(strip_terminal_controls_marked("a\tb"), "a\tb");
        assert_eq!(strip_terminal_controls_marked("a\u{202e}b"), "a…b");
        assert_eq!(strip_terminal_controls_marked("a\u{feff}b"), "a…b");
        assert_eq!(strip_terminal_controls_marked("a\u{200b}b"), "a…b");
        assert_eq!(strip_terminal_controls_marked("a\u{1b}\u{7}b"), "a…b");
        assert_eq!(strip_terminal_controls_marked("\u{1b}ab\u{202e}"), "…b…");
        assert_eq!(strip_terminal_controls_marked("plain"), "plain");
        assert_eq!(strip_terminal_controls_marked(""), "");
    }

    #[test]
    fn flatten_one_line_flattens_every_separator_and_marks_controls() {
        // The shared one-line form: newlines, tabs, and the Unicode
        // line/paragraph separators all become spaces, and terminal
        // controls are stripped with one marker per run — the same
        // flattening the plan text, the table cells, and the file
        // headers each did separately before.
        assert_eq!(flatten_one_line("a\nb\tc\u{2028}d\u{2029}e"), "a b c d e");
        assert_eq!(flatten_one_line("a\u{1b}[31mred"), "a…red");
        assert_eq!(flatten_one_line("plain"), "plain");
    }

    #[test]
    fn flatten_one_line_flattens_all_four_line_breaks() {
        // The marked strip keeps newlines and tabs, and U+2028/29
        // are not stripped at all: the flatten step turns all
        // four into spaces, and the strip still marks a removed
        // escape sequence.
        assert_eq!(flatten_one_line("a\nb\tc\u{2028}d\u{2029}e"), "a b c d e");
        assert_eq!(flatten_one_line("a\u{1b}[2Jb"), "a…b");
        assert_eq!(flatten_one_line("plain"), "plain");
    }

    #[test]
    fn body_preview_never_dumps_binary_bodies() {
        let body = "ok\0binary";
        assert_eq!(format_body_preview(body), "<binary body, 9 bytes>");
    }

    #[test]
    fn body_preview_marks_stripped_terminal_controls() {
        // A raw C1 control character is not caught by the binary
        // check (it only looks at C0 bytes), so the preview must
        // strip it; a bidirectional mark is stripped too. The C1
        // CSI eats its final byte, so the `t` goes with it. The
        // preview is printed raw to the terminal, so each removed
        // run leaves a marker where characters were removed.
        let preview = format_body_preview("ok\u{9b}te\u{202e}xt");
        assert!(!preview.chars().any(|c| c.is_control() && c != '\n'));
        assert!(!preview.contains('\u{202e}'));
        assert_eq!(preview, "ok…e…xt");
    }

    #[test]
    fn body_preview_truncation_marker_names_the_original_length() {
        // The credential redacts shorter than the original, so the
        // marker must name the original body, not the redacted one.
        let body = format!(
            r#"<auth password="hunter2-fake" />{}"#,
            "x".repeat(DEBUG_BODY_CAP)
        );
        let preview = format_body_preview(&body);
        assert!(preview.contains(&format!("[truncated, {} bytes total]", body.len())));
    }

    #[test]
    fn url_host_strips_userinfo_port_and_brackets() {
        assert_eq!(
            url_host("https://api.opensuse.org/source/foo"),
            "api.opensuse.org"
        );
        assert_eq!(
            url_host("https://user:secret@example.com:8443/source/foo"),
            "example.com"
        );
        // An encoded separator strips the same way: only the host
        // is ever printed, never the password.
        assert_eq!(
            url_host("https://user:MARKER%40example.com:8443/source/foo"),
            "example.com"
        );
        assert_eq!(url_host("http://[::1]:8080/test"), "::1");
        assert_eq!(url_host("not-a-url"), "");
        // A `://` in the query is not the scheme: the host is not
        // the nested URL's host, and a malformed URL with no
        // leading scheme names no host (plusky CR on #1255).
        assert_eq!(
            url_host("https:/user:MARKER@example.org/path?next=https://other.example.org"),
            ""
        );
        // A repaired authority names no host: the authority before
        // the first `/` is empty, so there is nothing to report.
        assert_eq!(url_host("https:///api.example.org"), "");
    }

    #[test]
    fn url_host_normalized_lowercases_the_host() {
        assert_eq!(
            url_host_normalized("https://API.OPENSUSE.ORG/source/foo"),
            "api.opensuse.org"
        );
        assert_eq!(url_host_normalized("not-a-url"), "");
    }

    #[test]
    fn url_host_normalized_matches_instance_validation() {
        // The debug line must not name a host for a URL instance
        // validation refuses: the `url` crate repairs an empty
        // authority (`https:///api.example.org` reads as host
        // `api.example.org`), an empty port, and a tab in the
        // scheme, while `split_api_url` refuses all of them — and
        // a URL with a query, a fragment, or userinfo never names
        // an API base either. A host carrying a control character
        // (the one shape the validation lets through, so a
        // mistyped URL can round-trip into its TOML example)
        // reports no host either: the debug line is terminal
        // output, and a control byte in it is not a host a human
        // can read.
        for bad in [
            "https:///api.example.org",
            "https://api.example.org:",
            "https://api.example.org:0",
            "https://api.example.org:notaport",
            "https://api.example.org?x=1",
            "https://api.example.org#frag",
            "https://user:secret@api.example.org",
            "ht\ttps://api.example.org",
            "https://api.example.org\\other",
            "https://exa\tmple.org",
            "http://127.0.0.1\u{1}x:3000",
        ] {
            assert_eq!(url_host_normalized(bad), "", "{bad:?}");
        }
        // Valid bases still report their host: the default port
        // folds, an explicit port is dropped, and a loopback http
        // base is a base too.
        assert_eq!(
            url_host_normalized("https://api.example.org:443/source/foo"),
            "api.example.org"
        );
        assert_eq!(
            url_host_normalized("https://api.example.org:8443/source/foo"),
            "api.example.org"
        );
        assert_eq!(url_host_normalized("http://127.0.0.1:3001"), "127.0.0.1");
        assert_eq!(url_host_normalized("https://[::1]:8443/x"), "::1");
    }

    #[test]
    fn redact_body_masks_triple_slash_and_nested_path_urls() {
        // OCR 194adee HIGH-1/HIGH-2: the body preview post-pass
        // inherits the URL sanitizer, so triple-slash and nested
        // path credentials must not reach a debug line.
        let redacted =
            redact_body("<scmsync>https:///alice:s3cret-pw@api.opensuse.org/project</scmsync>");
        assert!(!redacted.contains("s3cret-pw"), "{redacted}");
        let redacted = redact_body(
            "<scmsync>https://api.example.org/r/https://alice:s3cret-pw@evil.example/x</scmsync>",
        );
        assert!(!redacted.contains("s3cret-pw"), "{redacted}");
    }

    #[test]
    fn redact_body_masks_fragment_credentialed_urls() {
        // OCR 5bea5a7 F1: the body preview inherits the URL
        // sanitizer, so credentialed fragment forms must not reach
        // a debug line either.
        let redacted = redact_body(
            "<scmsync>https://host/p#https%3A%2F%2Falice%3As3cret-pw%40evil.example%2Fx</scmsync>",
        );
        assert!(!redacted.contains("s3cret-pw"), "{redacted}");
        let redacted =
            redact_body("<scmsync>https://host/p#alice:s3cret-pw@evil.example/x</scmsync>");
        assert!(!redacted.contains("s3cret-pw"), "{redacted}");
    }
}
