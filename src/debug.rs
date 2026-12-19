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
//! credential-redacted parse-or-suppress ([`redact_body`]: only a
//! body a dedicated parser claims whole prints, with credential
//! values masked in the parsed structure; anything else suppresses
//! to a byte count); headers are never printed, and a body that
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

/// The marker a credential value is replaced with.
const REDACTED: &str = "[redacted]";

/// One argv value with its credentials masked: a userinfo-bearing
/// URL collapses to `<url>` (the authority itself is the secret
/// carrier), anything else goes through the leaf redaction
/// ([`redact_text_leaf`]), which masks the whole value when it
/// carries a credential shape or assignment.
fn mask_arg_value(value: &str) -> String {
    if crate::url::url_text_has_userinfo(value) {
        "<url>".to_string()
    } else {
        redact_text_leaf(value)
    }
}

/// The flags the CLI itself defines, collected from the clap
/// command tree: long/short name to whether it takes a value.
/// The argv masker is an allowlist over this set — a flag the
/// CLI does not define masks its value, so a future
/// secret-valued flag is masked by construction until the CLI
/// defines it, and a defined credential-named flag masks by
/// name regardless.
pub struct KnownFlags {
    long: std::collections::HashMap<String, bool>,
    short: std::collections::HashMap<char, bool>,
}

impl KnownFlags {
    /// Collect every flag a clap command tree defines, long
    /// and short, with whether it takes a value. The CLI
    /// layer builds this from its own command definition and
    /// hands it to [`mask_argv`]; the debug channel itself
    /// never names the CLI layer.
    pub fn collect(command: &clap::Command) -> Self {
        fn walk(command: &clap::Command, flags: &mut KnownFlags) {
            for arg in command.get_arguments() {
                let takes_value = !matches!(
                    arg.get_action(),
                    clap::ArgAction::SetTrue
                        | clap::ArgAction::SetFalse
                        | clap::ArgAction::Count
                        | clap::ArgAction::Help
                        | clap::ArgAction::HelpShort
                        | clap::ArgAction::HelpLong
                        | clap::ArgAction::Version
                );
                if let Some(long) = arg.get_long() {
                    let entry = flags.long.entry(long.to_string()).or_insert(false);
                    *entry |= takes_value;
                }
                if let Some(aliases) = arg.get_all_aliases() {
                    for alias in aliases {
                        let entry = flags.long.entry(alias.to_string()).or_insert(false);
                        *entry |= takes_value;
                    }
                }
                if let Some(short) = arg.get_short() {
                    let entry = flags.short.entry(short).or_insert(false);
                    *entry |= takes_value;
                }
            }
            for sub in command.get_subcommands() {
                walk(sub, flags);
            }
        }
        let mut flags = KnownFlags {
            long: std::collections::HashMap::new(),
            short: std::collections::HashMap::new(),
        };
        walk(command, &mut flags);
        flags.long.insert("help".to_string(), false);
        flags.long.insert("version".to_string(), false);
        flags.short.insert('h', false);
        flags.short.insert('V', false);
        flags
    }
}

/// Argv (without argv[0]) with every secret-valued argument
/// masked, for the debug startup line. Allowlist, not
/// spelling-chasing: a long flag the CLI defines
/// ([`KnownFlags`]) keeps its value through
/// [`mask_arg_value`]; a credential-named flag
/// (`--scm-token`, `--api-key`, any future one — the shared
/// `crate::url::is_credential_name` judge) and a flag the CLI
/// does not define at all mask their value in both the
/// separate and `=` forms; `-A` / `--apiurl` mask whole (a URL
/// can carry userinfo); an unknown short flag masks its
/// cluster and neighbour. Every other word still passes
/// through [`mask_arg_value`], so a credentialed URL or
/// credential assignment never prints its secret whatever
/// carried it, and the joined words are judged together, so a
/// credential split across words (`Bearer` in one, its value
/// in the next) masks the line. Over-redacting a positional
/// that spells a flag is the safe direction, including after
/// `--`.
pub fn mask_argv(args: &[String], known: &KnownFlags) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    // How the next word is treated: masked whole, or kept
    // through the leaf redaction as a known flag's value.
    #[derive(Clone, Copy)]
    enum Next {
        Mask(&'static str),
        Value,
    }
    let mut next: Option<Next> = None;
    for arg in args {
        if let Some(action) = next.take() {
            out.push(match action {
                Next::Mask(marker) => marker.to_string(),
                Next::Value => mask_arg_value(arg),
            });
            continue;
        }
        if arg == "--" {
            out.push(arg.clone());
            continue;
        }
        if arg == "-A" || arg == "--apiurl" {
            out.push(arg.clone());
            next = Some(Next::Mask("<apiurl>"));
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
            // The flag name ends at the first character that
            // cannot be in one; anything attached after a
            // separator that is not `=` (`--token:value`) is
            // a value spelling, masked like the `=` form.
            let name_end = long
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
                .unwrap_or(long.len());
            let (name, attached) = long.split_at(name_end);
            let (value, attached_separator) = match attached.strip_prefix('=') {
                Some(value) => (Some(value), false),
                None if attached.is_empty() => (None, false),
                None => (
                    Some(
                        &attached[attached
                            .char_indices()
                            .nth(1)
                            .map_or(attached.len(), |(index, _)| index)..],
                    ),
                    true,
                ),
            };
            if name == "apiurl" {
                out.push("--apiurl=<apiurl>".to_string());
                continue;
            }
            if crate::url::is_credential_name(name) {
                match value {
                    Some(_) => {
                        out.push(format!("--{name}=[redacted]"));
                        if attached_separator {
                            next = Some(Next::Mask(REDACTED));
                        }
                    }
                    None => {
                        out.push(arg.clone());
                        next = Some(Next::Mask(REDACTED));
                    }
                }
                continue;
            }
            match known.long.get(name) {
                Some(&takes_value) => match value {
                    Some(value) if !attached_separator => {
                        out.push(format!("--{name}={}", mask_arg_value(value)))
                    }
                    Some(_) => out.push(format!("--{name}=[redacted]")),
                    None => {
                        out.push(arg.clone());
                        if takes_value {
                            next = Some(Next::Value);
                        }
                    }
                },
                None => match value {
                    Some(_) => {
                        out.push(format!("--{name}=[redacted]"));
                        if attached_separator {
                            next = Some(Next::Mask(REDACTED));
                        }
                    }
                    None => {
                        out.push(arg.clone());
                        next = Some(Next::Mask(REDACTED));
                    }
                },
            }
            continue;
        }
        if let Some(cluster) = arg.strip_prefix('-')
            && cluster
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
        {
            // A short-flag cluster: known boolean shorts pass,
            // a known value short takes the rest of the cluster
            // or the next word as its value, an unknown short
            // masks the cluster and the next word.
            let mut rendered = String::from("-");
            let chars = cluster.char_indices();
            let mut consumed_next: Option<Next> = None;
            let mut masked_cluster = false;
            for (index, short) in chars {
                match known.short.get(&short) {
                    Some(false) => rendered.push(short),
                    Some(true) => {
                        rendered.push(short);
                        let rest = &cluster[index + short.len_utf8()..];
                        let rest = rest.strip_prefix('=').unwrap_or(rest);
                        if rest.is_empty() {
                            consumed_next = Some(Next::Value);
                        } else {
                            rendered.push(' ');
                            rendered.push_str(&mask_arg_value(rest));
                        }
                        break;
                    }
                    None => {
                        rendered.push(short);
                        rendered.push_str(REDACTED);
                        masked_cluster = true;
                        // The unknown short may take the next
                        // word as its value wherever it sits
                        // in the cluster.
                        consumed_next = Some(Next::Mask(REDACTED));
                        break;
                    }
                }
            }
            let _ = masked_cluster;
            out.push(rendered);
            next = consumed_next;
            continue;
        }
        out.push(mask_arg_value(arg));
    }
    if let Some(action) = next {
        // A trailing flag with no value still masks, so the
        // line never ends on a dangling flag a reader could
        // mistake for a value that printed.
        out.push(match action {
            Next::Mask(marker) => marker.to_string(),
            Next::Value => REDACTED.to_string(),
        });
    }
    // A bare credential fragment word next to a value-shaped
    // word is a split credential, whichever order they came
    // in; the fragment's own masking must not barrier it.
    let fragment_split = args.windows(2).any(|pair| {
        let value_shaped = |word: &str| {
            word.chars()
                .filter(|c| is_credential_value_byte(*c as u8) && c.is_ascii())
                .count()
                >= 8
        };
        // A value word immediately before a credential flag
        // naming it (`MARKER --token=...`) is the same split
        // reversed; the value must be one bare token, so a
        // subcommand name before the flag does not count.
        let flag_names_credential = |word: &str| {
            let name = word.trim_start_matches('-');
            let name = name.split('=').next().unwrap_or(name);
            word.starts_with('-') && crate::url::is_credential_name(name)
        };
        let bare_value = |word: &str| {
            word.len() >= 8
                && word.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '+' | '/' | '=')
                })
        };
        (is_credential_fragment(&pair[0]) && value_shaped(&pair[1]))
            || (is_credential_fragment(&pair[1]) && value_shaped(&pair[0]))
            || (bare_value(&pair[0]) && flag_names_credential(&pair[1]))
    });
    // The startup line joins the words with spaces, so a
    // credential split across words is judged joined, in
    // either order, not only word by word.
    // A word carrying a masked value (`--scm-token=[redacted]`)
    // is a barrier for joined judging: shell words are
    // delimited, so no value continues into the next word.
    let join_words: Vec<String> = out
        .iter()
        .map(|word| {
            if word.contains(REDACTED) {
                REDACTED.to_string()
            } else {
                word.clone()
            }
        })
        .collect();
    if fragment_split || joined_leaves_carry_credential(&join_words, &join_words) {
        return vec![REDACTED.to_string()];
    }
    out
}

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

/// Redact bare credential shapes in `text`: an auth
/// scheme's credential (`Bearer <value>`, `Basic <value>`,
/// `Token <value>`), a known token prefix (`ghp_`, `github_pat_`,
/// `glpat-`, `xox*-`, `AKIA`, `AIza`, `sk-`) with a value long
/// enough to be a credential rather than a word, and a PEM private
/// key block's body. Prose naming the concepts (`the bearer token
/// expired`) passes through: the scheme form needs a value of at
/// least eight credential characters, the prefixes a long tail.
fn redact_credential_shapes(text: &str) -> String {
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
    // A compound name ending in credential vocabulary
    // (`create-token`) is a name, not a scheme value.
    let compound_name = value
        .rsplit(['-', '_'])
        .next()
        .is_some_and(is_credential_vocabulary_word);
    (value_len >= 8 && !compound_name).then_some((scheme_end, value_end))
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

/// True when one encoding layer of `text` carries a credential
/// shape: an auth scheme or known token prefix or PEM block
/// ([`redact_credential_shapes`]), a credentialed URL
/// (`crate::url::redact_credentials_in_text`), or a credential
/// assignment (`crate::url::text_has_credential_assignment`).
/// A detector only: the caller masks or suppresses the whole
/// leaf, so over-matching is the safe direction and no span
/// arithmetic decides what survives.
/// True when `word` is exactly credential-name vocabulary
/// (`password`, `token`, `auth`), not a value that merely
/// contains a stem (`password123` is a value).
fn is_credential_vocabulary_word(word: &str) -> bool {
    matches!(
        crate::url::normalize_name(word).as_str(),
        "user"
            | "password"
            | "passwd"
            | "passphrase"
            | "pwd"
            | "token"
            | "secret"
            | "credential"
            | "signature"
            | "sessionid"
            | "session"
            | "cookie"
            | "apikey"
            | "authorization"
            | "auth"
            | "accesskey"
            | "privatekey"
            | "private"
            | "bearer"
            | "basic"
            | "digest"
            | "negotiate"
            | "response"
            | "key"
            | "jwt"
            | "otp"
            | "sid"
            | "refresh"
    )
}

fn layer_carries_credential_with(text: &str, word_pair: bool) -> bool {
    crate::url::text_has_credential_assignment(text)
        || redact_credential_shapes(text) != text
        || crate::url::redact_credentials_in_text(text) != text
        || (word_pair && text_has_credential_word_pair(text))
        || text_has_credential_element(text)
}

/// True when `text` names a credential as a bare word and
/// carries a value-shaped word beside it (`password value`,
/// `token is value`): prose spelling of the assignment, no
/// separator needed. A detector only; over-matching masks
/// the whole leaf.
fn text_has_credential_word_pair(text: &str) -> bool {
    let words: Vec<&str> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let named = words
        .iter()
        .position(|word| crate::url::is_credential_name(word));
    let Some(named) = named else {
        return false;
    };
    words.iter().enumerate().any(|(index, word)| {
        index != named
            && *word != "redacted"
            && !is_credential_vocabulary_word(word)
            && word
                .bytes()
                .filter(|byte| is_credential_value_byte(*byte))
                .count()
                >= 8
    })
}

/// True when `text` spells a credential element
/// (`<password>value</password>` inside a leaf): the leaf is
/// not XML the parser judged, so the element name alone
/// condemns the whole leaf.
fn text_has_credential_element(text: &str) -> bool {
    let mut rest = text;
    while let Some(open) = rest.find('<') {
        rest = &rest[open + 1..];
        let name_source = rest.strip_prefix('/').unwrap_or(rest);
        let name_end = name_source
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':')))
            .unwrap_or(name_source.len());
        let name = &name_source[..name_end];
        if !name.is_empty() && crate::url::is_credential_name(name) {
            return true;
        }
        rest = name_source;
    }
    false
}

/// True when `text` itself, or any encoding layer of it
/// (percent, entity, escape, form `+` spacing — peeled by the
/// shared [`crate::url::decode_name_spelling`], capped), carries
/// a credential. A value still peelable past the cap is not
/// proven benign and counts as carrying one; an unknown entity
/// fails closed through the unresolvable sentinel the peeling
/// leaves behind.
fn text_carries_credential(text: &str) -> bool {
    text_carries_credential_with(text, true)
}

/// Glued joined leaves are judged without the word-pair
/// detector: gluing benign neighbours invents one long
/// word beside a credential name no leaf carried.
fn text_carries_credential_glued(text: &str) -> bool {
    text_carries_credential_with(text, false)
}

fn text_carries_credential_with(text: &str, word_pair: bool) -> bool {
    if layer_carries_credential_with(text, word_pair) {
        return true;
    }
    let decoded = crate::url::decode_name_spelling(&text.replace('+', " "));
    if decoded != text && layer_carries_credential_with(&decoded, word_pair) {
        return true;
    }
    crate::url::decode_name_spelling(&decoded) != decoded
}

/// One leaf value (a JSON string, an XML text node or attribute
/// value, a form value, an error-summary diagnosis, an argv
/// word) with its credentials masked: credentialed URLs and
/// auth-scheme/token-prefix/PEM shapes redact in place, and a
/// leaf that still carries a credential after that — an
/// assignment, an encoded layer, an unresolvable spelling —
/// masks whole. The leaf is the unit a parser already
/// delimited, so nothing here scans for where a value ends.
pub(crate) fn redact_text_leaf(text: &str) -> String {
    let redacted = redact_credential_shapes(&crate::url::redact_credentials_in_text(text));
    if text_carries_credential(&redacted) {
        REDACTED.to_string()
    } else {
        redacted
    }
}

/// True when `text` is a bare credential name or scheme
/// fragment with no value attached (`token=`, `Bearer`): the
/// leaf itself carries no secret, so joined judging keeps the
/// fragment instead of treating its masking as a barrier a
/// neighbouring value could hide behind.
fn is_credential_fragment(text: &str) -> bool {
    let folded: String = crate::url::decode_name_spelling(text.trim())
        .chars()
        .filter(|c| !crate::url::is_name_format_char(*c))
        .collect::<String>()
        .to_lowercase();
    let name = folded.trim_end_matches(['=', ':']);
    // The unresolvable sentinel (an unknown entity in the
    // spelling) counts as a name character: `Bear&foo;r` is a
    // fragment whatever the entity stood for.
    // A compound fragment is name vocabulary only
    // (`api-key`, `session-id`, `x-auth`): a value that
    // merely starts with a credential word (`key-fake`)
    // is a value, not a fragment.
    let compound = name.split(['-', '_']).all(|part| {
        crate::url::is_credential_name(part)
            || matches!(part, "api" | "x" | "id" | "access" | "private" | "refresh")
    });
    crate::url::is_credential_name(name)
        && compound
        && folded.len() - name.len() <= 1
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_') || c == '\u{e000}')
}

/// True when `text` ends in a bare credential fragment — a
/// scheme or name with its value in the next leaf
/// (`Authorization: Bearer `, `see token=`): the leaf carries
/// no secret itself, so joined judging keeps it whole.
fn ends_with_credential_fragment(text: &str) -> bool {
    let trimmed = text.trim_end();
    let last = trimmed
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | '['))
        .next()
        .unwrap_or("");
    is_credential_fragment(last)
}

/// The leaf form joined judging sees: a masked fragment leaf
/// keeps its fragment, any other masked leaf is a barrier.
fn leaf_for_join(original: &str, rendered: &str) -> String {
    if rendered == REDACTED
        && (is_credential_fragment(original) || ends_with_credential_fragment(original))
    {
        original.to_string()
    } else {
        rendered.to_string()
    }
}

/// The join form for a stream/delimited-string leaf (JSON
/// string, XML character data): a leaf with a masked part
/// joins by its original, so a value continuing into the
/// next leaf (`token=[redacted]` then the tail across a
/// comment) is judged whole and suppresses, instead of the
/// masking acting as a barrier. Form pairs and attribute
/// values are delimited by their syntax and keep the
/// barrier rule ([`leaf_for_join`]).
fn leaf_for_join_masked(original: &str, rendered: &str) -> String {
    if rendered.contains(REDACTED) {
        original.to_string()
    } else {
        rendered.to_string()
    }
}

/// True when the leaves of a parsed body, joined, carry a
/// credential no single leaf carried: a scheme in one leaf and
/// its value in the next is one credential to a reader, in
/// either order. Both the full leaf sequence (names and
/// values) and the value-only sequence are judged, glued and
/// space-joined; a `[redacted]` leaf is a barrier the join
/// does not cross. The joined scan of one segment is bounded
/// by a byte budget, and the budget fails closed: a segment
/// that outgrows it with leaves still unjudged counts as
/// carrying a credential, so the caller suppresses whole.
/// Counting original leaf bytes cannot bound what prints — a
/// masked leaf renders far shorter than its original, so a
/// following leaf enters the printed preview however long
/// the masked original was — and stopping the scan there
/// printed that leaf unjudged.
fn joined_leaves_carry_credential(all: &[String], values: &[String]) -> bool {
    const BUDGET: usize = 8192;
    for leaves in [all, values] {
        let mut segment: Vec<&str> = Vec::new();
        let mut segment_len = 0usize;
        let mut segments: Vec<Vec<&str>> = Vec::new();
        for (index, leaf) in leaves.iter().enumerate() {
            if segment_len > BUDGET {
                // Leaves past the budget are unjudged joined:
                // fail closed unless nothing but barriers and
                // empty leaves remains, which carries nothing.
                if leaves[index..]
                    .iter()
                    .any(|leaf| !leaf.is_empty() && leaf != REDACTED)
                {
                    return true;
                }
                break;
            }
            if leaf == REDACTED {
                if !segment.is_empty() {
                    segments.push(std::mem::take(&mut segment));
                    segment_len = 0;
                }
                continue;
            }
            segment_len += leaf.len();
            segment.push(leaf);
        }
        if !segment.is_empty() {
            segments.push(segment);
        }
        for segment in segments {
            if segment.len() < 2 {
                continue;
            }
            // A credential name as its own leaf beside a
            // value-shaped leaf is the name/value pattern
            // (`{"name":"password","value":...}`), whatever
            // shape the joined text spells.
            let named = segment.iter().position(|leaf| is_credential_fragment(leaf));
            if let Some(named) = named
                && segment.iter().enumerate().any(|(index, leaf)| {
                    index != named
                        && !is_credential_fragment(leaf)
                        && !leaf.contains(char::is_whitespace)
                        && leaf
                            .bytes()
                            .filter(|byte| is_credential_value_byte(*byte))
                            .count()
                            >= 8
                })
            {
                return true;
            }
            if text_carries_credential_glued(&segment.join(""))
                || text_carries_credential(&segment.join(" "))
            {
                return true;
            }
            // Reversed order is judged space-joined only: a
            // glued reversal invents a scheme value out of
            // benign neighbours (`expired` + `bearer`).
            let reversed: Vec<&str> = segment.iter().rev().copied().collect();
            if text_carries_credential(&reversed.join(" ")) {
                return true;
            }
        }
    }
    false
}

/// The outcome of offering a body to one shape's parser:
/// redacted and re-serialized, claimed by the shape but
/// suppressed whole (malformed, or a credential split across
/// leaves), or not this shape at all.
enum BodyPreview {
    Redacted(String),
    Suppressed,
    NotClaimed,
}

/// JSON body: parsed whole by serde_json, credential-keyed
/// values masked in the tree, string leaves leaf-redacted,
/// re-serialized canonically. A body that opens as JSON but
/// does not parse whole suppresses.
fn redact_json_body(body: &str) -> BodyPreview {
    let trimmed = body.trim().trim_start_matches('\u{feff}').trim();
    if !trimmed.starts_with(['{', '[', '"']) {
        return BodyPreview::NotClaimed;
    }
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return BodyPreview::Suppressed;
    };
    let mut all: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    redact_json_value(&mut value, &mut all, &mut values);
    if joined_leaves_carry_credential(&all, &values) {
        return BodyPreview::Suppressed;
    }
    match serde_json::to_string(&value) {
        Ok(serialized) => BodyPreview::Redacted(serialized),
        Err(_) => BodyPreview::Suppressed,
    }
}

fn redact_json_value(
    value: &mut serde_json::Value,
    all: &mut Vec<String>,
    values: &mut Vec<String>,
) {
    match value {
        serde_json::Value::Object(map) => {
            let taken = std::mem::take(map);
            for (key, mut item) in taken {
                // A key is a leaf too: one spelling an
                // assignment or a credentialed URL masks
                // like any other leaf.
                let rendered_key = redact_text_leaf(&key);
                all.push(rendered_key.clone());
                if crate::url::is_credential_name(&key) {
                    let empty = match &item {
                        serde_json::Value::String(text) => text.is_empty(),
                        serde_json::Value::Array(items) => items.is_empty(),
                        serde_json::Value::Object(map) => map.is_empty(),
                        serde_json::Value::Null => true,
                        _ => false,
                    };
                    // A masked value that is itself a
                    // credential name joins by its original:
                    // it names the value in a later leaf.
                    let joined = match &item {
                        serde_json::Value::String(text) if empty => String::new(),
                        serde_json::Value::String(text) => leaf_for_join(text, REDACTED),
                        _ => REDACTED.to_string(),
                    };
                    if !empty {
                        item = serde_json::Value::String(REDACTED.to_string());
                    }
                    all.push(joined.clone());
                    values.push(joined);
                } else {
                    redact_json_value(&mut item, all, values);
                }
                map.insert(rendered_key, item);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json_value(item, all, values);
            }
        }
        serde_json::Value::String(text) => {
            let rendered = redact_text_leaf(text);
            let joined = leaf_for_join_masked(text, &rendered);
            *text = rendered;
            all.push(joined.clone());
            values.push(joined);
        }
        other => {
            all.push(other.to_string());
            values.push(other.to_string());
        }
    }
}

/// A valid XML name for the preview parser: name characters
/// only, no entity or percent spelling — a spelled name is
/// not well-formed XML and suppresses the body instead of
/// being judged by readings.
fn is_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_alphabetic() || c == '_' => {}
        _ => return false,
    }
    name.chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

fn escape_xml_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_xml_attr(text: &str) -> String {
    escape_xml_text(text).replace('"', "&quot;")
}

/// XML body: walked as quick-xml events under strict settings
/// (end names checked, dangling `&` and unmatched ends are
/// errors), one root, balanced, no DOCTYPE, unknown entities
/// are errors, names must be plain XML names. Credential
/// elements (by element name or a `name` attribute naming a
/// credential) mask their whole content; credential
/// attributes mask their value; other text and attribute
/// values are leaf-redacted; comments, processing
/// instructions, and the declaration are dropped, never
/// printed. Re-serialized canonically from the events — raw
/// spans never pass through, so a malformed tail cannot keep
/// a completed span alive: any parse failure suppresses the
/// whole preview.
fn redact_xml_body(body: &str) -> BodyPreview {
    use quick_xml::events::Event;

    let trimmed = body.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('<') {
        return BodyPreview::NotClaimed;
    }
    let mut reader = quick_xml::Reader::from_str(trimmed);
    let config = reader.config_mut();
    config.trim_text(false);
    config.check_end_names = true;
    config.allow_dangling_amp = false;
    config.allow_unmatched_ends = false;

    let mut out = String::with_capacity(trimmed.len());
    let mut all: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut root_seen = false;
    // Depth inside a credential element whose content masks:
    // events still parse and validate, nothing emits.
    let mut masking_depth = 0usize;
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return BodyPreview::Suppressed,
        };
        let empty_element = matches!(event, Event::Empty(_));
        match event {
            Event::Eof => break,
            Event::DocType(_) => return BodyPreview::Suppressed,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Text(text) => {
                let Ok(decoded) = quick_xml::escape::unescape(&text) else {
                    return BodyPreview::Suppressed;
                };
                if stack.is_empty() {
                    if !decoded.trim().is_empty() {
                        return BodyPreview::Suppressed;
                    }
                    continue;
                }
                if masking_depth > 0 {
                    continue;
                }
                let leaf = redact_text_leaf(&decoded);
                let joined = leaf_for_join_masked(&decoded, &leaf);
                all.push(joined.clone());
                values.push(joined);
                out.push_str(&escape_xml_text(&leaf));
            }
            Event::CData(text) => {
                if stack.is_empty() {
                    return BodyPreview::Suppressed;
                }
                if masking_depth > 0 {
                    continue;
                }
                let leaf = redact_text_leaf(&text);
                let joined = leaf_for_join_masked(&text, &leaf);
                all.push(joined.clone());
                values.push(joined);
                out.push_str(&escape_xml_text(&leaf));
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
                        _ => return BodyPreview::Suppressed,
                    },
                    Err(_) => return BodyPreview::Suppressed,
                };
                if stack.is_empty() {
                    return BodyPreview::Suppressed;
                }
                if masking_depth > 0 {
                    continue;
                }
                let leaf = redact_text_leaf(&decoded);
                let joined = leaf_for_join_masked(&decoded, &leaf);
                all.push(joined.clone());
                values.push(joined);
                out.push_str(&escape_xml_text(&leaf));
            }
            Event::Start(tag) | Event::Empty(tag) => {
                let empty = empty_element;
                let name = tag.name().as_ref().to_string();
                if !is_xml_name(&name) {
                    return BodyPreview::Suppressed;
                }
                if stack.is_empty() {
                    if root_seen {
                        return BodyPreview::Suppressed;
                    }
                    root_seen = true;
                }
                let local = name.rsplit(':').next().unwrap_or(&name).to_string();
                let mut credential = crate::url::is_credential_name(&local);
                let mut attributes: Vec<(String, String)> = Vec::new();
                let mut seen_attrs: Vec<String> = Vec::new();
                for attr in tag.attributes() {
                    let Ok(attr) = attr else {
                        return BodyPreview::Suppressed;
                    };
                    let key = attr.key.as_ref().to_string();
                    if !is_xml_name(&key) || seen_attrs.contains(&key) {
                        return BodyPreview::Suppressed;
                    }
                    seen_attrs.push(key.clone());
                    let Ok(value) = quick_xml::escape::unescape(&attr.value) else {
                        return BodyPreview::Suppressed;
                    };
                    let value = value.into_owned();
                    let key_local = key.rsplit(':').next().unwrap_or(&key);
                    if crate::url::normalize_name(key_local) == "name"
                        && crate::url::is_credential_name(&value)
                    {
                        credential = true;
                    }
                    attributes.push((key, value));
                }
                if masking_depth > 0 {
                    if !empty {
                        masking_depth += 1;
                        stack.push(name);
                    }
                    continue;
                }
                all.push(name.clone());
                out.push('<');
                out.push_str(&name);
                for (key, value) in &attributes {
                    let key_local = key.rsplit(':').next().unwrap_or(key);
                    all.push(key.clone());
                    let rendered = if (credential
                        && crate::url::normalize_name(key_local) != "name")
                        || crate::url::is_credential_name(key_local)
                    {
                        REDACTED.to_string()
                    } else {
                        redact_text_leaf(value)
                    };
                    let joined = leaf_for_join(value, &rendered);
                    all.push(joined.clone());
                    values.push(joined);
                    out.push(' ');
                    out.push_str(key);
                    out.push_str("=\"");
                    out.push_str(&escape_xml_attr(&rendered));
                    out.push('"');
                }
                if empty {
                    out.push_str("/>");
                } else {
                    out.push('>');
                    if credential {
                        out.push_str(REDACTED);
                        all.push(REDACTED.to_string());
                        values.push(REDACTED.to_string());
                        masking_depth = 1;
                    }
                    stack.push(name);
                }
            }
            Event::End(tag) => {
                let name = tag.name().as_ref().to_string();
                match stack.pop() {
                    Some(open) if open == name => {}
                    _ => return BodyPreview::Suppressed,
                }
                if masking_depth > 0 {
                    masking_depth -= 1;
                    if masking_depth == 0 {
                        out.push_str("</");
                        out.push_str(&name);
                        out.push('>');
                    }
                    continue;
                }
                out.push_str("</");
                out.push_str(&name);
                out.push('>');
            }
        }
    }
    if !root_seen || !stack.is_empty() {
        return BodyPreview::Suppressed;
    }
    if joined_leaves_carry_credential(&all, &values) {
        return BodyPreview::Suppressed;
    }
    BodyPreview::Redacted(out)
}

/// A body that is one URL: parsed whole by the `url` crate,
/// sanitized by the shared URL sanitizer (userinfo stripped,
/// credential query/fragment values redacted), and suppressed
/// when the sanitized form still reads as carrying a
/// credential — the residual detector suppresses instead of
/// judging readings of a credential assignment.
fn redact_url_body(body: &str) -> BodyPreview {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace()) || !trimmed.contains("://")
    {
        return BodyPreview::NotClaimed;
    }
    if url::Url::parse(trimmed).is_err() {
        return BodyPreview::NotClaimed;
    }
    let sanitized = crate::url::sanitize_url_for_error(trimmed);
    if text_carries_credential(&sanitized) {
        return BodyPreview::Suppressed;
    }
    BodyPreview::Redacted(sanitized)
}

/// Form body: `name=value` pairs joined by `&`, strictly —
/// form-charset only, every `%` a valid percent escape, every
/// pair carrying `=`. Pair names decode before the credential
/// check, decoded values go through the leaf detector, and a
/// credential pair masks its value. Anything outside the
/// grammar is not a form body and suppresses with the rest.
fn redact_form_body(body: &str) -> BodyPreview {
    let trimmed = body.trim();
    if trimmed.is_empty() || !trimmed.contains('=') {
        return BodyPreview::NotClaimed;
    }
    let form_char = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '-' | '.'
                    | '_'
                    | '~'
                    | '%'
                    | '+'
                    | '/'
                    | ':'
                    | '@'
                    | '!'
                    | '$'
                    | '('
                    | ')'
                    | '*'
                    | ','
                    | '='
                    | '&'
            )
    };
    if !trimmed.chars().all(form_char) {
        return BodyPreview::NotClaimed;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return BodyPreview::Suppressed;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut all: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    for (index, pair) in trimmed.split('&').enumerate() {
        let Some((name, value)) = pair.split_once('=') else {
            return BodyPreview::Suppressed;
        };
        if name.is_empty() {
            return BodyPreview::Suppressed;
        }
        let decoded_name = crate::url::percent_decode(&name.replace('+', " "));
        let decoded_value = crate::url::percent_decode(&value.replace('+', " "));
        if index > 0 {
            out.push('&');
        }
        all.push(decoded_name.clone());
        if (crate::url::is_credential_name(&decoded_name)
            || text_carries_credential(&decoded_value))
            && !value.is_empty()
        {
            out.push_str(name);
            out.push('=');
            out.push_str(REDACTED);
            let joined = leaf_for_join(&decoded_value, REDACTED);
            all.push(joined.clone());
            values.push(joined);
        } else {
            out.push_str(pair);
            all.push(decoded_value.clone());
            values.push(decoded_value);
        }
    }
    if joined_leaves_carry_credential(&all, &values) {
        return BodyPreview::Suppressed;
    }
    BodyPreview::Redacted(out)
}

/// Redact credential values in `body` for the `--debug-body`
/// preview, parse-or-suppress: the body prints only when a
/// dedicated parser claims it whole — JSON (serde_json), XML
/// (quick-xml, strict, no DOCTYPE), one URL (the `url` crate),
/// or form pairs — with credential values masked in the
/// parsed structure and the result re-serialized. A body in
/// no claimed shape, a malformed body, and a body whose
/// leaves joined carry a credential all suppress whole:
/// `<body suppressed, N bytes>`. There is no raw-text scan:
/// prose, YAML, header blocks, and malformed markup are not
/// proven safe by spelling checks, so they do not print.
pub fn redact_body(body: &str) -> String {
    if body.trim().is_empty() {
        return String::new();
    }
    for preview in [
        redact_json_body(body),
        redact_xml_body(body),
        redact_url_body(body),
        redact_form_body(body),
    ] {
        match preview {
            BodyPreview::Redacted(redacted) => return redacted,
            BodyPreview::Suppressed => break,
            BodyPreview::NotClaimed => continue,
        }
    }
    format!("<body suppressed, {} bytes>", body.len())
}

fn is_binary_body(body: &str) -> bool {
    body.bytes()
        .any(|b| b == 0 || b == 0x7f || (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t'))
}

/// The body preview printed behind `--debug-body`: a binary
/// body is never dumped (`<binary body, N bytes>`); a text
/// body goes through [`redact_body`] (parse-or-suppress) and
/// is truncated at [`DEBUG_BODY_CAP`] bytes, at a character
/// boundary, with a marker naming the original body's total
/// length (the redacted form can be shorter, so the marker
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
        assert!(!redacted.contains("hunter2-fake"), "{redacted}");
        assert!(!redacted.contains("tok-fake"), "{redacted}");
        // `auth` is a credential name: its whole content
        // masks, attributes included.
        assert_eq!(
            redacted,
            r#"<request><auth password="[redacted]" token="[redacted]" other="[redacted]"/></request>"#
        );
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
        // Re-serialized canonically: attribute values untouched,
        // the empty-element spelling normalized.
        let body = r#"<package name="geectl" project="openSUSE:Factory" />"#;
        assert_eq!(
            redact_body(body),
            r#"<package name="geectl" project="openSUSE:Factory"/>"#
        );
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
        assert_eq!(redacted, "<auth>[redacted]</auth>");
    }

    #[test]
    fn redact_body_redacts_namespaced_element_text() {
        let body = "<ns:password>hunter2-fake</ns:password>";
        assert_eq!(redact_body(body), "<ns:password>[redacted]</ns:password>");
    }

    #[test]
    fn redact_body_suppresses_yaml_and_header_forms() {
        // Parse-or-suppress: YAML and header blocks are no
        // claimed shape, so they suppress whole instead of
        // being scanned for assignment spellings.
        for body in [
            "password: hunter2-fake\ntoken=tok-fake\nname: keep",
            "Authorization: Basic dXNlcjpwYXNzZmFrZQ==\nHost: api.opensuse.org",
            "Cookie: pref=dark; openSUSE_session=sess-fake\nHost: api.opensuse.org",
        ] {
            let redacted = redact_body(body);
            assert!(redacted.contains("suppressed"), "{body} -> {redacted}");
            assert!(!redacted.contains("fake"), "{body} -> {redacted}");
        }
        // The same values inside a claimed shape mask as leaves.
        let redacted = redact_body(r#"{"cookie":"pref=dark; openSUSE_session=sess-fake"}"#);
        assert!(!redacted.contains("sess-fake"), "{redacted}");
        let redacted = redact_body("<summary>Authorization: Bearer MARKERvalue123</summary>");
        assert!(!redacted.contains("MARKER"), "{redacted}");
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
    fn redact_body_suppresses_a_long_word_in_linear_time() {
        // An unclaimed body suppresses without a scan: a
        // million-byte word costs the shape checks only.
        let word = "a".repeat(1_000_000);
        let start = std::time::Instant::now();
        assert!(redact_body(&word).contains("suppressed"));
        assert!(redact_body(&format!("{word} token=tok-fake")).contains("suppressed"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn redact_body_suppresses_bare_prose() {
        // Prose is no claimed shape: it suppresses even when it
        // only names the concepts.
        let body = "the password policy is strict and the token system is new";
        assert!(redact_body(body).contains("suppressed"));
    }

    #[test]
    fn redact_body_suppresses_malformed_json() {
        // A literal newline inside a JSON string is malformed
        // JSON: the whole body suppresses.
        let body = "{\"password\": \"hunter2-\nfake\"}";
        let redacted = redact_body(body);
        assert!(!redacted.contains("hunter2-"), "{redacted}");
        assert!(redacted.contains("suppressed"), "{redacted}");
    }

    #[test]
    fn redact_body_suppresses_bare_value_split_at_angle_bracket() {
        let redacted = redact_body("password=hunter2-fake<next>keep");
        assert!(!redacted.contains("hunter2-fake"), "{redacted}");
        assert!(redacted.contains("suppressed"), "{redacted}");
    }

    #[test]
    fn redact_body_suppresses_unquoted_json_scalars() {
        let redacted = redact_body(r#"{"token": tok-fake, "name": "keep"}"#);
        assert!(!redacted.contains("tok-fake"), "{redacted}");
        assert!(redacted.contains("suppressed"), "{redacted}");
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
    fn redact_body_suppresses_single_quoted_keys() {
        let redacted = redact_body("{'password': 'hunter2-fake', 'name': 'keep'}");
        assert!(!redacted.contains("hunter2-fake"), "{redacted}");
        assert!(redacted.contains("suppressed"), "{redacted}");
    }

    #[test]
    fn redact_body_redacts_element_text_with_space_before_close() {
        assert_eq!(
            redact_body("<password >hunter2-fake</password>"),
            "<password>[redacted]</password>"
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
        let body =
            r#"<status><data name="id">1</data><data name="project">test:factory</data></status>"#;
        assert_eq!(redact_body(body), body);
        // A two-root fragment is not a document: it suppresses.
        let fragment = r#"<data name="id">1</data><data name="project">test:factory</data>"#;
        assert!(redact_body(fragment).contains("suppressed"));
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
        // Malformed markup suppresses the whole preview: no
        // completed span survives a malformed tail.
        for body in [
            r#"<status>ok</status><password id="1">MARKERvalue123"#,
            r#"<package name="geectl"><title>Keep</title>"#,
            "<status>ok</status></stray>",
            "<3 hearts and keep",
        ] {
            let redacted = redact_body(body);
            assert!(redacted.contains("suppressed"), "{body} -> {redacted}");
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
    }

    #[test]
    fn redact_body_redacts_credential_elements_in_prose() {
        // A credential element embedded in prose: prose is no
        // claimed shape, so every spelling suppresses whole.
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
        // Prose around markup is no claimed shape, benign or
        // not: the whole body suppresses.
        for body in [
            r#"error <password id="1">MARKERvalue123</password> end"#,
            r#"error <data name="id">1</data> end"#,
            r#"error <package name="geectl">keep</package> end"#,
        ] {
            let redacted = redact_body(body);
            assert!(redacted.contains("suppressed"), "{body} -> {redacted}");
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
    }

    #[test]
    fn redact_body_redacts_malformed_structured_assignments() {
        // A structured credential value in a body no parser
        // claims whole (truncated JSON, a flow sequence)
        // suppresses with the rest of the body.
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
        assert!(redacted.contains("suppressed"), "{redacted}");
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
        // Character data carrying a literal assignment
        // suppresses the preview whole: the masked leaf joins
        // by its original, so a continuation cannot hide
        // behind the masking.
        let redacted = redact_body("<summary>token=MARKERvalue123 and more</summary>");
        assert!(!redacted.contains("MARKER"), "{redacted}");
        assert!(redacted.contains("suppressed"), "{redacted}");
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
        assert!(
            !mask_argv(&args, crate::cli::known_flags())
                .join(" ")
                .contains("MARKER")
        );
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
            assert!(
                !mask_argv(&args, crate::cli::known_flags())
                    .join(" ")
                    .contains("MARKER"),
                "{args:?}"
            );
        }
        // Benign claimed content keeps its shape; prose with an
        // unresolvable entity suppresses like all prose.
        assert!(redact_body("hello &foo; chips").contains("suppressed"));
        for body in [
            "<p>fish &amp; chips</p>",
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
            assert!(
                !mask_argv(&args, crate::cli::known_flags())
                    .join(" ")
                    .contains("MARKER"),
                "{args:?}"
            );
        }
        assert!(redact_body("%a\u{e9} hello").contains("suppressed"));
        // Benign claimed shapes keep their content; benign
        // prose suppresses like all prose.
        for body in [
            r#"{"name":"keep","title":"hello world"}"#,
            "<p>fish &amp; chips</p>",
        ] {
            let redacted = redact_body(body);
            assert!(
                redacted.contains("keep") || redacted.contains("chips"),
                "{body} -> {redacted}"
            );
        }
        assert!(
            redact_body("the bearer token expired and the basic auth failed")
                .contains("suppressed")
        );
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
            assert!(
                !mask_argv(&args, crate::cli::known_flags())
                    .join(" ")
                    .contains("MARKER"),
                "{args:?}"
            );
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
        assert!(
            mask_argv(&args, crate::cli::known_flags())
                .join(" ")
                .contains("expired")
        );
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
        // `--next` is no flag the CLI defines: the allowlist
        // masks its value encoded or not. A defined flag keeps
        // a benign encoded value and masks a credential one.
        let args: Vec<String> = [
            "--next=https%3A%2F%2Fuser%3AMARKERpw%40host.example/x",
            "Bearer%20MARKERvalue123",
            "--instance=https%3A%2F%2Fhost.example%2Fhome",
            "--instance=https%3A%2F%2Fuser%3AMARKERpw%40host.example/x",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let masked = mask_argv(&args, crate::cli::known_flags()).join(" ");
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
        // The same shapes inside a claimed body mask as leaves.
        let redacted = redact_body(r#"{"next":"Bearer abcdef0123456789fake"}"#);
        assert!(!redacted.contains("abcdef0123456789fake"), "{redacted}");
        // Ordinary prose naming the concepts suppresses like
        // all prose.
        let body = "the bearer token expired and the basic auth failed";
        assert!(redact_body(body).contains("suppressed"));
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
    fn body_preview_passes_short_claimed_bodies_through() {
        assert_eq!(
            format_body_preview(r#"{"name":"keep"}"#),
            r#"{"name":"keep"}"#
        );
        assert_eq!(format_body_preview("hello"), "<body suppressed, 5 bytes>");
    }

    #[test]
    fn body_preview_truncates_long_bodies_with_a_marker() {
        let body = format!("<p>{}</p>", "x".repeat(DEBUG_BODY_CAP + 100));
        let preview = format_body_preview(&body);
        assert!(preview.starts_with("<p>"));
        assert!(preview.contains(&format!("[truncated, {} bytes total]", body.len())));
    }

    #[test]
    fn body_preview_truncates_at_a_character_boundary() {
        // A multi-byte character straddling the cap must not split:
        // the preview stays valid UTF-8 and the marker still names
        // the total. The `<p>a` prefix puts the cap inside a
        // two-byte character.
        let body = format!("<p>a{}</p>", "é".repeat(DEBUG_BODY_CAP));
        let preview = format_body_preview(&body);
        assert!(preview.contains(&format!("[truncated, {} bytes total]", body.len())));
        // `<p>a` plus 1022 whole `é`s is exactly the cap; the
        // next `é` would straddle it.
        assert_eq!(preview.matches('é').count(), 1022);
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
        let preview = format_body_preview("<p>ok\u{9b}te\u{202e}xt</p>");
        assert!(!preview.chars().any(|c| c.is_control() && c != '\n'));
        assert!(!preview.contains('\u{202e}'));
        assert_eq!(preview, "<p>ok…e…xt</p>");
    }

    #[test]
    fn body_preview_truncation_marker_names_the_original_length() {
        // The credential redacts shorter than the original, so the
        // marker must name the original body, not the redacted one.
        let body = format!(
            r#"<data password="hunter2-fake">{}</data>"#,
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
    #[test]
    fn redact_body_suppresses_unparsable_bodies() {
        // Parse-or-suppress: a body no dedicated parser claims
        // whole is suppressed, never scanned for spellings.
        for body in [
            "<data name=\"token>MARKER123",
            "<data name=\"tok&foo;n>MARKER123",
            "https://h.example/?x=1&#38;token=MARKER123",
            "https://h.example/?x=1&#x26;token=MARKER123",
            "the token is MARKER123 and more prose",
            "password: MARKER123\nname: keep",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
            assert!(redacted.contains("suppressed"), "{body} -> {redacted}");
        }
    }

    #[test]
    fn parse_or_suppress_pins() {
        // Every malformed spelling suppresses whole,
        // marker absent by construction.
        for body in [
            "<data name=\"token>MARKER123",
            "<data name=\"tok&foo;n>MARKER123",
            "https://h.example/?x=1&#38;token=MARKER123",
            "https://h.example/?x=1&#x26;token=MARKER123",
            "<password id=\"1\">MARKER123</password></stray>",
            "<password id=\"1\">MARKER123",
            "<!DOCTYPE data [<!ENTITY foo \"e\">]><data name=\"tok&foo;n\">MARKER123</data>",
            "next=https%3A%2F%2Falice%3AMARKERpw%40host.example%2Fx&name=keep",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        // Well-formed bodies retain their preview.
        assert_eq!(
            redact_body(r#"<status code="ok"><summary>done</summary></status>"#),
            r#"<status code="ok"><summary>done</summary></status>"#
        );
        assert_eq!(
            redact_body(r#"{"name":"keep","id":1}"#),
            r#"{"id":1,"name":"keep"}"#
        );
        assert_eq!(redact_body("name=keep&id=1"), "name=keep&id=1");
        // Argv allowlist: an undefined flag masks its value, a
        // defined flag keeps a benign one.
        let args: Vec<String> = ["--frobnicate", "MARKER123", "--instance", "keep"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let masked = mask_argv(&args, crate::cli::known_flags()).join(" ");
        assert!(!masked.contains("MARKER"), "{masked}");
        assert!(masked.contains("--instance keep"), "{masked}");
        // Error-summary leaf: assignment masks whole, ordinary
        // diagnosis passes.
        assert_eq!(
            redact_text_leaf("token=MARKER123 refused"),
            "token [redacted] refused"
        );
        assert_eq!(redact_text_leaf("bad input"), "bad input");
    }

    #[test]
    fn joined_leaf_scan_budget_fails_closed() {
        // A masked first leaf longer than the joined-scan
        // budget renders short, so the next leaf enters the
        // printed preview: when the scan budget runs out
        // before that leaf is judged joined, the preview
        // suppresses whole instead of printing it unjudged.
        let bearer = format!("Bearer {}", "a".repeat(9000));
        let body = format!(r#"["{bearer}","MARKERcontinuation123"]"#);
        let preview = format_body_preview(&body);
        assert!(!preview.contains("MARKER"), "{preview}");
        assert!(preview.contains("suppressed"), "{preview}");
        // The same split across XML text leaves suppresses.
        let body = format!("<r><a>{bearer}</a><b>MARKERcontinuation123</b></r>");
        let preview = format_body_preview(&body);
        assert!(!preview.contains("MARKER"), "{preview}");
        assert!(preview.contains("suppressed"), "{preview}");
        // Benign leaves past the budget suppress too: the
        // budget is a fail-closed bound, not a truncation the
        // preview can hide behind.
        let leaves: Vec<String> = (0..200)
            .map(|i| format!(r#""leaf{i:04}-{}""#, "x".repeat(64)))
            .collect();
        let body = format!("[{}]", leaves.join(","));
        assert!(format_body_preview(&body).contains("suppressed"));
        // A single huge benign leaf has no following leaf to
        // leave unjudged and still previews truncated.
        let body = format!(r#"["{}"]"#, "x".repeat(9000));
        let preview = format_body_preview(&body);
        assert!(preview.contains("[truncated,"), "{preview}");
    }

    #[test]
    fn credential_name_beside_value_never_prints() {
        // Name/value pattern on every body surface, prose
        // spellings, snippet spellings, short credential
        // names, and credential spellings inside JSON keys.
        for body in [
            r#"{"name":"Authorization","value":"MARKER123"}"#,
            r#"{"key":"password","value":"MARKER123"}"#,
            r#"{"a":"secret","b":"MARKER123"}"#,
            r#"["password","MARKER123"]"#,
            r#"{"token":"","value":"MARKER123"}"#,
            "name=Authorization&value=MARKER123",
            "a=password&b=MARKER123",
            "token=&value=MARKER123",
            "<r><a>password</a><b>MARKER123</b></r>",
            r#"<r><entry key="password" value="MARKER123"/></r>"#,
            r#"{"note":"password MARKER123"}"#,
            r#"{"note":"token is MARKER123"}"#,
            r#"{"note":"<password>MARKER123</password>"}"#,
            r#"{"note":"token>MARKER123"}"#,
            r#"{"auth":"MARKER123"}"#,
            r#"{"session":"MARKER123"}"#,
            r#"{"key":"MARKER123"}"#,
            r#"{"jwt":"MARKER123"}"#,
            "<r><auth>MARKER123</auth></r>",
            "auth=MARKER123&ok=1",
            r#"<r auth="MARKER123"/>"#,
            r#"{"token=MARKER123":"ok"}"#,
            r#"{"Bearer MARKER123":"ok"}"#,
            "https://example.org/password/MARKER123",
            "https://example.org/p?jwt=MARKER123",
        ] {
            let redacted = redact_body(body);
            assert!(!redacted.contains("MARKER"), "{body} -> {redacted}");
        }
        // Argv: unknown short mid-cluster, attached
        // separator spellings, short credential names.
        for args in [
            vec!["-token", "MARKER123"],
            vec!["-Zx", "MARKER123"],
            vec!["--token:MARKER123"],
            vec!["--password.MARKER123"],
            vec!["--foo:MARKER123"],
            vec!["auth", "MARKER123"],
            vec!["session", "MARKER123"],
        ] {
            let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let masked = mask_argv(&owned, crate::cli::known_flags()).join(" ");
            assert!(!masked.contains("MARKER"), "{args:?} -> {masked}");
        }
        // Summary leaf prose spelling.
        assert!(!redact_text_leaf("password MARKER123 refused").contains("MARKER"));
        // Benign neighbours still print.
        assert_eq!(
            redact_body("<p>the <b>bearer</b> token expired</p>"),
            "<p>the <b>bearer</b> token expired</p>"
        );
        assert_eq!(redact_text_leaf("user not found"), "user not found");
    }
}
