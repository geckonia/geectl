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
    } else if encoded_layers_carry_credential(value) {
        REDACTED.to_string()
    } else {
        crate::url::redact_credentials_in_text(value)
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
            if crate::url::is_credential_name(name) {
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

/// Read a run of name characters (`[A-Za-z0-9_-]`) starting at
/// `start`. Returns the index just past the run and the name, or
/// `None` when there is no name character at `start`.
fn read_name(body: &str, start: usize) -> Option<(usize, &str)> {
    let bytes = body.as_bytes();
    let mut end = start;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric()
            || bytes[end] == b'_'
            || bytes[end] == b'-'
            || bytes[end] == b'.')
    {
        end += 1;
    }
    if end == start {
        return None;
    }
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

/// The text content of the credential element opening at `body[i]`
/// (`<name>text</name>`, with an optional namespace prefix, or
/// `<tag name="credential">text</tag>` where the `name` attribute
/// carries the credential name — the shape OBS token responses use:
/// `<data name="token">SECRET</data>`):
/// returns the text's byte range, ending at the next `<` (or the
/// end of the body). `None` when the tag at `i` is not a credential
/// element — a non-credential name, a closing tag, a self-closing
/// tag, or a tag carrying attributes but no credential `name`
/// attribute.
fn credential_element_text(body: &str, i: usize) -> Option<(usize, usize)> {
    let bytes = body.as_bytes();
    let (mut pos, mut name) = read_name(body, i + 1)?;
    if pos < bytes.len() && bytes[pos] == b':' {
        let (local_end, local) = read_name(body, pos + 1)?;
        name = local;
        pos = local_end;
    }
    let tag_is_credential = crate::url::is_credential_name(name);
    // A tag carrying attributes is left alone — unless one of them
    // is a `name` attribute whose value is a credential name: the
    // element text is then the credential's value.
    let mut has_attributes = false;
    let mut named_credential = false;
    loop {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            return None;
        }
        if bytes[pos] == b'>' {
            if !named_credential && !(tag_is_credential && !has_attributes) {
                return None;
            }
            let text_start = pos + 1;
            let mut text_end = text_start;
            while text_end < bytes.len() && bytes[text_end] != b'<' {
                text_end += 1;
            }
            return Some((text_start, text_end));
        }
        // A self-closing tag has no element text; anything else
        // here is not an attribute, so the tag is malformed.
        if bytes[pos] == b'/' {
            return None;
        }
        let (attr_end, attr_name) = read_name(body, pos)?;
        pos = attr_end;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return None;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
            return None;
        }
        let close = scan_quoted(body, pos, bytes[pos])?;
        has_attributes = true;
        if attr_name.eq_ignore_ascii_case("name")
            && crate::url::is_credential_name(&body[pos + 1..close])
        {
            named_credential = true;
        }
        pos = close + 1;
    }
}

/// Try to redact a quoted credential name starting at `body[i]`
/// (the opening quote): when the quoted text is a credential name
/// followed by an assignment, return the value's byte range, with
/// the end at the closing quote for a quoted value. `None` when this
/// is not a credential assignment.
fn try_redact_quoted_name(body: &str, i: usize, quote: u8) -> Option<(usize, usize)> {
    let close = scan_quoted(body, i, quote)?;
    let name = &body[i + 1..close];
    if !crate::url::is_credential_name(name) {
        return None;
    }
    assignment_value(body, close + 1, value_shape(name))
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
    let text = redact_pem_blocks(text);
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic()
            && (i == 0 || !is_shape_word_byte(bytes[i - 1]))
            && let Some(end) = credential_shape_end(&text, i)
        {
            out.push_str(REDACTED);
            i = end;
            continue;
        }
        // An auth scheme keeps its name; only the credential goes.
        if bytes[i].is_ascii_alphabetic()
            && (i == 0 || !is_shape_word_byte(bytes[i - 1]))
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

fn is_shape_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_credential_value_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

/// The end of a known-prefix credential starting at `start`, when
/// the tail is long enough to be a credential.
fn credential_shape_end(text: &str, start: usize) -> Option<usize> {
    let rest = &text[start..];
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
        if let Some(tail) = rest.strip_prefix(prefix) {
            let tail_len = tail
                .bytes()
                .take_while(|b| is_credential_value_byte(*b))
                .count();
            if tail_len >= *min_tail {
                return Some(start + prefix.len() + tail_len);
            }
            return None;
        }
    }
    // An AWS access key id: `AKIA` plus sixteen upper-case/digit
    // characters, exactly.
    if let Some(tail) = rest.strip_prefix("AKIA") {
        let tail_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            .count();
        if tail_len >= 16 {
            return Some(start + 4 + tail_len);
        }
    }
    None
}

/// An auth scheme at `start` (`Bearer`, `Basic`, `Token`, any
/// case) followed by its credential: returns the scheme's end and
/// the credential's end. The credential is at least eight
/// credential characters, so prose (`bearer token expired`) is
/// not a shape.
fn auth_scheme_value(text: &str, start: usize) -> Option<(usize, usize)> {
    let rest = &text[start..];
    for scheme in ["bearer", "basic", "token"] {
        let Some(after) = rest.get(..scheme.len()) else {
            continue;
        };
        if !after.eq_ignore_ascii_case(scheme) {
            continue;
        }
        let bytes = rest.as_bytes();
        let mut i = scheme.len();
        if i >= bytes.len() || !bytes[i].is_ascii_whitespace() {
            return None;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value_start = i;
        while i < bytes.len() && is_credential_value_byte(bytes[i]) {
            i += 1;
        }
        if i - value_start >= 8 {
            return Some((start + scheme.len(), start + i));
        }
        return None;
    }
    None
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
/// then XML entity decoding. A layer that changes the value
/// shortens it (an entity spelling is longer than its character, a
/// `%XX` sequence longer than its byte; a lossy replacement
/// character is no longer than the sequence it came from and
/// holds no further sequence), so peeling to a fixed point
/// terminates.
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
fn redact_plain_text(text: &str) -> String {
    redact_credential_shapes(&crate::url::redact_credentials_in_text(
        &redact_body_scan_plain(text),
    ))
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
/// Layers peel until a fixed point, so a doubly encoded value
/// counts the same as a singly encoded one.
fn encoded_layers_carry_credential(value: &str) -> bool {
    if !value.contains(['%', '&', '+']) {
        return false;
    }
    let mut current = value.to_string();
    loop {
        let decoded = decode_layer(&current);
        if decoded == current {
            return false;
        }
        if redact_plain_text(&decoded) != decoded {
            return true;
        }
        current = decoded;
    }
}

/// True when `value` itself, or any encoded layer of it, carries
/// a credential.
fn value_carries_credential(value: &str) -> bool {
    redact_plain_text(value) != value || encoded_layers_carry_credential(value)
}

/// True when `name` is credential-bearing after peeling its
/// encoding layers, so a doubly encoded form name counts the same
/// as a singly encoded one.
fn encoded_name_is_credential(name: &str) -> bool {
    let mut current = name.to_string();
    loop {
        if crate::url::is_credential_name(&current) {
            return true;
        }
        let decoded = decode_layer(&current);
        if decoded == current {
            return false;
        }
        current = decoded;
    }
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
/// credential-shape redaction. The result is re-serialized
/// compactly: a preview, not a round-trip. `None` when the body
/// is not JSON, so the caller falls through to the next shape.
fn redact_json_body(body: &str) -> Option<String> {
    let trimmed = body.trim().trim_start_matches('\u{feff}').trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }
    let mut value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    redact_json_value(&mut value);
    serde_json::to_string(&value).ok()
}

fn redact_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                if crate::url::is_credential_name(key) {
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
                } else {
                    redact_json_value(item);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        serde_json::Value::String(text) => {
            *text = redact_credential_shapes(&crate::url::redact_credentials_in_text(
                &redact_body_scan(text),
            ));
        }
        _ => {}
    }
}

/// Parser-based XML redaction: the body is walked as quick-xml
/// events with raw spans, so non-credential content passes through
/// byte-identical while a credential element's whole content —
/// text, CDATA, nested markup, attributes on the tag — redacts,
/// as does a credential attribute's value and the content of an
/// element whose `name` attribute names a credential (the OBS
/// token shape, entity spellings decoded for the check). `None`
/// when the body does not walk as balanced markup, so the caller
/// falls through to the name scan.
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

    struct Frame {
        name: String,
        credential: bool,
        content_start: usize,
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut spans: Vec<(usize, usize, Option<String>)> = Vec::new();
    let mut saw_element = false;
    // Consecutive character-data events (text, entity references,
    // CDATA) form one span: a credential split across them
    // (`Bearer&#32;...`, `Bearer <![CDATA[...]]>`) is one value
    // to an XML reader, so it is judged as one here.
    let mut pending: Option<(usize, usize, String)> = None;
    loop {
        let start = base + reader.buffer_position() as usize;
        let event = reader.read_event().ok()?;
        let end = base + reader.buffer_position() as usize;
        match event {
            Event::Text(text) => {
                let decoded = quick_xml::escape::unescape(&text)
                    .map(|value| value.into_owned())
                    .unwrap_or_else(|_| text.to_string());
                push_character_data(body, &mut spans, &mut pending, start, end, &decoded);
            }
            Event::CData(text) => {
                push_character_data(body, &mut spans, &mut pending, start, end, &text);
            }
            Event::GeneralRef(reference) => {
                let decoded = match reference.resolve_char_ref() {
                    Ok(Some(c)) => c.to_string(),
                    Ok(None) => match &*reference {
                        "amp" => "&".to_string(),
                        "lt" => "<".to_string(),
                        "gt" => ">".to_string(),
                        "apos" => "'".to_string(),
                        "quot" => "\"".to_string(),
                        _ => format!("&{};", &*reference),
                    },
                    Err(_) => format!("&{};", &*reference),
                };
                push_character_data(body, &mut spans, &mut pending, start, end, &decoded);
            }
            Event::Start(tag) => {
                flush_character_data(body, &mut spans, &mut pending);
                saw_element = true;
                let credential = xml_tag_credential(&tag, start, &mut spans)?;
                stack.push(Frame {
                    name: tag.name().as_ref().to_string(),
                    credential,
                    content_start: end,
                });
            }
            Event::Empty(tag) => {
                flush_character_data(body, &mut spans, &mut pending);
                saw_element = true;
                xml_tag_credential(&tag, start, &mut spans)?;
            }
            Event::End(tag) => {
                flush_character_data(body, &mut spans, &mut pending);
                let name = tag.name().as_ref().to_string();
                let pos = stack.iter().rposition(|frame| frame.name == name)?;
                // Every drained frame judges: a mismatched close
                // (`<a><password>x</a>`) must not drop the
                // credential frame it implicitly closes.
                for frame in stack.drain(pos..) {
                    if frame.credential && start > frame.content_start {
                        spans.push((frame.content_start, start, None));
                    }
                }
            }
            Event::Eof => {
                flush_character_data(body, &mut spans, &mut pending);
                break;
            }
            // Comments and processing instructions are not
            // credential elements, but their content can still
            // carry a credential assignment: scan it and replace
            // the span when the scan redacts.
            Event::Comment(_) | Event::PI(_) => {
                flush_character_data(body, &mut spans, &mut pending);
                let inner = &body[start..end];
                let scanned = redact_body_scan(inner);
                if scanned != inner {
                    spans.push((start, end, Some(scanned)));
                }
            }
            // A DOCTYPE can declare entities carrying anything:
            // it never rides the preview.
            Event::DocType(_) => {
                flush_character_data(body, &mut spans, &mut pending);
                spans.push((start, end, None));
            }
            _ => flush_character_data(body, &mut spans, &mut pending),
        }
    }
    if !saw_element || !stack.is_empty() {
        return None;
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
            flush_character_data(body, spans, pending);
            *pending = Some((start, end, decoded.to_string()));
        }
    }
}

/// Judge one coalesced character-data span: the raw span scans as
/// text, and the decoded concatenation is checked whole, so a
/// credential split across text, entity, and CDATA events redacts
/// even when no single event carries it. The scanned form stands
/// when it no longer carries the credential; otherwise the whole
/// span redacts.
fn flush_character_data(
    body: &str,
    spans: &mut Vec<(usize, usize, Option<String>)>,
    pending: &mut Option<(usize, usize, String)>,
) {
    let Some((start, end, decoded)) = pending.take() else {
        return;
    };
    let raw = &body[start..end];
    let scanned = redact_text(raw);
    if value_carries_credential(&decoded)
        && value_carries_credential(&decode_character_data(&scanned))
    {
        spans.push((start, end, None));
    } else if scanned != raw {
        spans.push((start, end, Some(scanned)));
    }
}

/// The character data a raw span reads as: CDATA wrappers drop,
/// entity spellings decode. Used to re-judge a scanned span.
fn decode_character_data(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    loop {
        let Some(open) = rest.find("<![CDATA[") else {
            out.push_str(&unescape_or_raw(rest));
            return out;
        };
        out.push_str(&unescape_or_raw(&rest[..open]));
        let after = &rest[open + "<![CDATA[".len()..];
        match after.find("]]>") {
            Some(close) => {
                out.push_str(&after[..close]);
                rest = &after[close + "]]>".len()..];
            }
            None => {
                out.push_str(after);
                return out;
            }
        }
    }
}

fn unescape_or_raw(text: &str) -> String {
    quick_xml::escape::unescape(text)
        .map(|value| value.into_owned())
        .unwrap_or_else(|_| text.to_string())
}

/// Whether an XML tag is a credential element — its local name is
/// credential-bearing, or a `name` attribute's decoded value is —
/// recording a redaction span for every credential attribute's
/// value. `tag_start` is the `<` position in the body. `None`
/// when an attribute does not parse, so the caller falls through
/// to the name scan.
fn xml_tag_credential(
    tag: &quick_xml::events::BytesStart<'_>,
    tag_start: usize,
    spans: &mut Vec<(usize, usize, Option<String>)>,
) -> Option<bool> {
    let local = tag.local_name().as_ref().to_string();
    let mut credential = crate::url::is_credential_name(&local);
    // Attribute values borrow from the tag buffer, whose start is
    // the name's start, one byte past the `<` in the body.
    let buffer_start = tag.name().as_ref().as_ptr() as usize;
    for attr in tag.attributes().with_checks(false) {
        let attr = attr.ok()?;
        let key = attr.key.as_ref().to_string();
        let key_local = key.rsplit(':').next().unwrap_or(&key);
        if key_local.eq_ignore_ascii_case("name") {
            let decoded = quick_xml::escape::unescape(&attr.value).ok()?;
            if crate::url::is_credential_name(&decoded) {
                credential = true;
            }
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
        let value_start = tag_start + 1 + value_offset;
        if crate::url::is_credential_name(key_local) {
            spans.push((value_start, value_start + attr.value.len(), None));
        } else {
            // A non-credential attribute can still carry a
            // credential assignment in its value.
            let scanned = redact_body_scan(&attr.value);
            if scanned != attr.value.as_ref() {
                spans.push((value_start, value_start + attr.value.len(), Some(scanned)));
            }
        }
    }
    Some(credential)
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
        if name.is_empty() {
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
    let redacted = redact_json_body(body)
        .or_else(|| redact_xml_body(body))
        .or_else(|| redact_form_body(body))
        .unwrap_or_else(|| redact_body_scan(body));
    redact_credential_shapes(&crate::url::redact_credentials_in_text(&redacted))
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
/// keeping the name and quote style. Malformed input is left
/// alone: an unterminated quote or an empty value copies through
/// verbatim.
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
        if bytes[i].is_ascii_alphabetic()
            && let Some((after_name, name)) = read_name(body, i)
        {
            if crate::url::is_credential_name(name)
                && let Some((value_start, value_end)) =
                    assignment_value(body, after_name, value_shape(name))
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
    fn redact_body_leaves_unterminated_quotes_alone() {
        let body = r#"password="hunter2-fake"#;
        assert_eq!(redact_body(body), body);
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
