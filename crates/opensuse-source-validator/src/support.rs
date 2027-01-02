//! Shared low-level helpers the checks and geectl both need:
//! the bounded, symlink-safe file reads behind the snapshot
//! reader and geectl's credential files, the URL
//! credential-redaction graph and terminal-strip helpers the
//! findings render through (geectl's `url`/`debug` modules
//! re-export them), percent-decoding/encoding, and the md5
//! file digest. Doc-hidden seam items, not stable API.

use std::path::Path;

/// Open `path` for reading without blocking on unix: a FIFO at the
/// path has no writer, so a plain open would block until one arrives;
/// `O_NONBLOCK` makes the open return at once, and the caller then
/// refuses non-regular files before reading. For a regular file the
/// flag is a no-op for reads. On non-unix this is a plain open.
#[doc(hidden)]
pub fn open_file_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// Open `path` as a directory without blocking: `O_DIRECTORY` makes
/// the open itself refuse anything that is not a directory, so a
/// device at the path never runs its open handler and a FIFO never
/// blocks the open — the type is settled by the open, not by a
/// metadata check afterwards. Unix-only: the only caller opens the
/// snapshot root under `#[cfg(unix)]`; the Windows directory
/// identity goes through `windows_path_information` instead.
#[cfg(unix)]
#[doc(hidden)]
pub fn open_dir_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_DIRECTORY)
        .open(path)
}

/// The identity of the file or directory at `path` on Windows:
/// volume serial number, file index, and link count from
/// `GetFileInformationByHandle`. std exposes those only behind
/// the unstable `windows_by_handle` feature and the crate forbids
/// `unsafe`, so the safe `winapi-util` wrapper is the route — a
/// real identity, where the stable std metadata offers only
/// timestamps. `FILE_FLAG_BACKUP_SEMANTICS` is what lets the open
/// name a directory at all; it is harmless for a regular file.
/// The open asks for `FILE_READ_ATTRIBUTES` only, so a write-only
/// destination or a directory without list permission still
/// identifies. The open follows symlinks, like the metadata
/// checks the callers pair it with.
#[cfg(windows)]
#[doc(hidden)]
pub fn windows_path_information(path: &Path) -> std::io::Result<winapi_util::file::Information> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_READ_ATTRIBUTES (0x80), FILE_FLAG_BACKUP_SEMANTICS
    // (0x02000000).
    let file = std::fs::OpenOptions::new()
        .access_mode(0x80)
        .custom_flags(0x0200_0000)
        .open(path)?;
    winapi_util::file::information(&file)
}

/// Like [`windows_path_information`], but the open names the
/// reparse point itself (`FILE_FLAG_OPEN_REPARSE_POINT`), so a
/// symlink identifies as the link, not its target — the
/// identity a rename moves. A dangling link still opens.
#[cfg(windows)]
#[doc(hidden)]
pub fn windows_link_information(path: &Path) -> std::io::Result<winapi_util::file::Information> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_READ_ATTRIBUTES (0x80), FILE_FLAG_BACKUP_SEMANTICS
    // (0x02000000), FILE_FLAG_OPEN_REPARSE_POINT (0x00200000).
    let file = std::fs::OpenOptions::new()
        .access_mode(0x80)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?;
    winapi_util::file::information(&file)
}

/// Open `path` for the guarded bounded read: non-blocking on unix
/// like [`open_file_nonblocking`], but without following a symlink
/// — `O_NOFOLLOW` on unix, `FILE_FLAG_OPEN_REPARSE_POINT` on
/// Windows — so the open itself refuses a link instead of opening
/// its target first. Other platforms open plainly, and the type
/// check in `read_bounded_file_opened` refuses a link where the
/// platform reports one. Plain config reads keep the shared opener: a
/// user config file is legitimately a symlink.
#[doc(hidden)]
pub fn open_file_nofollow_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x00200000): open the link
        // itself, not its target; the type check in
        // `read_bounded_file_opened` refuses it.
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        // No no-follow open on this platform: the plain open
        // stands, and the type check in `read_bounded_file_opened`
        // still refuses a link where the platform reports one.
        std::fs::File::open(path)
    }
}

/// Map a failed no-follow open of a symlink to an input refusal:
/// the kernel reports `ELOOP` for a link, and the callers pin
/// `InvalidInput` for a refused link.
#[cfg(unix)]
fn symlink_open_error(e: std::io::Error) -> std::io::Error {
    if e.raw_os_error() == Some(libc::ELOOP) {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path is a symlink")
    } else {
        e
    }
}

/// Whether `path` names a directory, from its own type
/// without opening it: a stat, so a FIFO at the path cannot block
/// the check. A vanished path reads as not-a-directory and the
/// caller's original error stands.
fn path_is_directory(path: &Path) -> bool {
    std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

/// Read a file in production, bounded and symlink-safe: the open
/// is non-blocking on unix, so a FIFO at the path cannot block the
/// open, and it does not follow a symlink — the open itself
/// refuses a link on unix, and on Windows it returns the link,
/// which the type check below refuses. The file the open returns
/// is the file the checks apply to — its fstat identity must match
/// the path's lstat identity (dev, ino) on unix, so a path swapped
/// after the open is refused rather than silently read — and a
/// non-regular file (a device, a pipe, a directory) is refused
/// before any read, so reading it can neither block nor return
/// unbounded data. The size check is enforced while reading
/// (`take(max_bytes + 1)`), so a file that grows between the open
/// and the read is still capped; a file over the cap fails instead
/// of truncating silently. The cap arithmetic is checked: a
/// `max_bytes` too large to add one to is refused instead of
/// wrapping to an empty read. A file that vanishes between the
/// directory listing and the open fails with `NotFound`: the caller
/// decides what a missing file means — nothing here reads as an
/// empty file. A dangling symlink is a broken link, not a missing
/// file, so it is refused as invalid input. The mode is the opened
/// file's unix mode (`None` off unix); the bytes are returned
/// undecoded, so the caller decodes them.
#[doc(hidden)]
pub fn read_bounded_file_production(
    path: &Path,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    // Non-blocking on unix, so a FIFO at the path cannot block the
    // open; the regular-file check below refuses it before any read.
    let file = match open_file_nofollow_nonblocking(path) {
        Ok(file) => file,
        Err(e) => {
            // A directory is never a readable content file: on
            // Windows the open itself fails with access denied
            // before the non-regular check below can run, so a
            // directory named `*.spec` would surface as a
            // permission error instead of an input refusal. Name
            // it here, from the path's own type (a stat, not an
            // open, so it cannot block), and the callers classify
            // it correctly.
            if path_is_directory(path) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "path is a directory",
                ));
            }
            #[cfg(unix)]
            return Err(symlink_open_error(e));
            #[cfg(not(unix))]
            return Err(e);
        }
    };
    let meta = file.metadata()?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::MetadataExt;
        let link = std::fs::symlink_metadata(path)?;
        if (link.dev(), link.ino()) != (meta.dev(), meta.ino()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path does not name the file that was opened (symlink or swapped path)",
            ));
        }
        Some(meta.mode())
    };
    #[cfg(not(unix))]
    let mode = None;
    read_bounded_file_opened(file, meta, mode, max_bytes)
}

/// Read an already-open file, bounded: the opened file's own
/// checks — it must be a regular file and not a symlink — then the
/// capped read. The symlink check is what refuses a link opened
/// with `FILE_FLAG_OPEN_REPARSE_POINT` on Windows; on unix the
/// no-follow open already refused it.
fn read_bounded_file_opened(
    file: std::fs::File,
    meta: std::fs::Metadata,
    mode: Option<u32>,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    use std::io::Read;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is a symlink",
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let limit = max_bytes.checked_add(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "max_bytes too large to bound safely",
        )
    })?;
    let mut contents = Vec::new();
    file.take(limit as u64).read_to_end(&mut contents)?;
    if contents.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("file exceeds {max_bytes} bytes"),
        ));
    }
    Ok((mode, contents))
}

/// Read a file from a directory already opened as a handle, bound
/// to that directory: on Linux the entry is opened through
/// `/proc/self/fd/<dirfd>/<name>`, so the kernel resolves the name
/// against the opened directory itself — replacing the enclosing
/// directory between the listing and the read cannot redirect the
/// read to a different file than the one listed. Other platforms
/// have no handle-relative open in safe code (the crate forbids
/// `unsafe`, so `openat` is unavailable) and open by path instead
/// (see [`read_bounded_file_production`]): the no-follow open and
/// the type check still refuse links there.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn read_bounded_file_at(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    use std::os::unix::io::AsRawFd;
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
    let file = match open_file_nofollow_nonblocking(&path) {
        Ok(file) => file,
        Err(e) => return Err(symlink_open_error(e)),
    };
    let meta = file.metadata()?;
    let mode = {
        use std::os::unix::fs::MetadataExt;
        Some(meta.mode())
    };
    read_bounded_file_opened(file, meta, mode, max_bytes)
}

/// Decode `%XX` sequences in a branch value (the fragment or the
/// `trackingbranch` value may carry an encoded branch name). A
/// malformed sequence is left as-is rather than failing the whole
/// parse — the branch is validated again by the server.
#[doc(hidden)]
pub fn percent_decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

#[doc(hidden)]
pub fn is_terminal_safe(c: char) -> bool {
    !is_sanitize_stripped(c)
}

/// A stripped character: C0 controls except tab/newline, DEL, C1 controls,
/// bidi/directional marks, zero-width characters, and the Unicode Tags block —
/// the same classes the script's `_sanitize.sanitize` strips.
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

/// Untrusted input printed raw: eat escape sequences whole (a half-stripped one
/// could still execute) and leave a failed sequence's bytes behind (visible
/// text must survive).
pub fn strip_terminal_controls(text: &str) -> String {
    strip_terminal_impl(text, false)
}

/// The marker left where [`strip_terminal_controls_marked`] removed
/// characters: an ellipsis, one per run of removed characters, so a
/// reader of the text output can tell that something was there.
pub const STRIP_MARKER: char = '\u{2026}';

/// Like [`strip_terminal_controls`], but one [`STRIP_MARKER`] per run of
/// removed characters (a whole escape sequence is one run), so a reader can
/// tell something was there; the parse keeps the silent form, so payloads and
/// JSON output never carry the marker and values that round-trip to the server
/// are filed unstripped.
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

/// A file name for a one-line diagnostic: line breaks, tabs,
/// backslashes, terminal controls, and invisible bidi/format
/// characters escape in place (`bad\nname` reads as the two
/// characters `\\` and `n`), so the displayed name stays
/// identifiable without breaking the diagnostic across lines
/// or steering the terminal. Ordinary text, combining marks
/// included, prints as itself. The raw name still drives
/// every comparison; only the display form escapes.
pub fn escape_display_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            c if c.is_control()
                || matches!(c,
                    '\u{00ad}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{2028}' | '\u{2029}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206f}'
                    | '\u{034f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                    | '\u{fff9}'..='\u{fffb}'
                    | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}'
                    | '\u{e0000}'..='\u{e007f}'
                    | '\u{e0100}'..='\u{e01ef}') =>
            {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Accumulates stripper output, collapsing each run of removed content to one
/// [`STRIP_MARKER`] when `marked`.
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
            // C1 single-byte forms of CSI and OSC; the C1 OSC has no ESC-ST
            // terminator, so an ESC inside it is payload and the sequence runs
            // to the end of the text.
            '\u{9b}' => strip_csi(&mut chars, &mut sink),
            '\u{9d}' => strip_osc(&mut chars, &mut sink, false),
            c if is_sanitize_stripped(c) => sink.drop(),
            c => sink.keep(c),
        }
    }
    sink.finish()
}

/// Buffer until the final byte, so a non-sequence gives its bytes back and the
/// terminating character survives for the outer loop.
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

/// End at the line/text end so one crafted line cannot hide the lines after it;
/// a stray ESC breaks the sequence atomically (payload survives). `esc_st` is
/// false for the C1 OSC, which has no ESC-ST terminator.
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
                        // Not an ST: the payload survives, and the
                        // two-character rule eats the ESC and the character
                        // after it.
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

/// The most encoding layers a credential check peels. A value still
/// carrying encoded layers past the cap is not shown benign, so
/// every peeling check fails closed there — the value redacts, the
/// name counts as credential-bearing, the authority strips whole —
/// instead of peeling to a fixed point, which costs a full scan per
/// layer on a nested encoding (`%252525...`) a server can craft in
/// a few kilobytes.
pub(crate) const MAX_ENCODED_LAYERS: usize = 8;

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
#[doc(hidden)]
pub fn raw_authority_has_ignored_characters(authority: &str) -> bool {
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
#[doc(hidden)]
pub fn after_leading_scheme(text: &str) -> Option<&str> {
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
/// the gate must open for them.
#[doc(hidden)]
pub fn value_may_carry_credentials(value: &str) -> bool {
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
    // `@`, so those two keep the shape-only check. The scheme
    // matched literally above, so its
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
        // Still encoded past the layer cap: the head is not shown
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
        // Past the layer cap the segment is not shown free of a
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
        // `git:MARKER@host` still strips there instead.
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
            // userinfo-only gap as the decoded predicate: a
            // `//evil?token=<redacted>` carries no `@`, so a
            // userinfo-only gate lets the secret into the line. The
            // encoded check below closes the same gap for encoded
            // segments: the rescan can only find literal `://`/`@`,
            // which an encoded segment has none of, so a
            // percent-encoded credentialed segment survives verbatim.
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
            // shown free of a password colon, so the whole token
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
/// error output.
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
    // output while the error path strips the identical string.
    // A bare username (`ssh:user@host`)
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
            // Still encoded past the layer cap: not shown benign,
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
    // `git@host`). The single-slash arm runs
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
    // while the error path stripped it.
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
/// A pair still peelable past the layer cap is not shown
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
/// in the query, not in userinfo, so a userinfo-only check misses it.
/// A non-credential name with a plain value
/// (`?next=bar`) passes through unchanged. The name-only rule is
/// what the free-text scanner gates on: there the rescan sanitizes
/// a nested scheme in place and keeps the shape, while
/// wholesale-sanitizing the span would redact the whole nested URL
/// instead of just its credential - a value that decodes to a
/// credentialed URL is therefore not a gate here; the rescan
/// catches it.
#[doc(hidden)]
pub fn url_has_credential_pair(url: &str) -> bool {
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
#[doc(hidden)]
pub fn url_has_nested_credential_url(url: &str) -> bool {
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
/// check, and the whole-URL sanitizer strips it, so the gate
/// must trigger on it.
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
/// counts as a credential, since it is not shown benign.
fn decodes_to_credential_url(segment: &str) -> bool {
    decodes_to_credential_url_at(segment, 0)
}

fn decodes_to_credential_url_at(segment: &str, depth: usize) -> bool {
    if depth >= MAX_ENCODED_LAYERS {
        // Nested pair values recurse here; past the cap the value
        // is not shown benign and counts as a credential.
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
    // to input. The URL shape (`://` or a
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
    "passcode",
    "pincode",
    "pwd",
    "token",
    "secret",
    "credential",
    "signature",
    "sessionid",
    "sessid",
    "authkey",
    "authcode",
    "sessionkey",
    "csrf",
    "xsrf",
    "totp",
    "hmac",
    "ticket",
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
#[doc(hidden)]
pub fn decode_name_spelling(name: &str) -> String {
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
#[doc(hidden)]
pub fn is_name_format_char(c: char) -> bool {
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
#[doc(hidden)]
pub fn normalize_name(name: &str) -> String {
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
    fold_name_chars(&current)
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' ' | '"' | '\'' | '.' | ':' | '/'))
        .collect()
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
/// `monkey`, `sig` every `signal`, `code` every `barcode`.
/// A part is a run of alphanumerics between separators, so
/// `x-auth`, `api-key`, `session_id`, and a bare `pass`,
/// `sig`, `code`, `pin`, or `pat` parameter hit while
/// `author`, `monkey`, and `signal` do not. Joined
/// compounds of the short parts (`authkey`, `sessionkey`,
/// `phpsessid`) are stems above, since no separator splits
/// them into parts.
const CREDENTIAL_NAME_PARTS: &[&str] = &[
    "auth", "session", "key", "jwt", "otp", "sid", "private", "refresh", "pass", "sig", "code",
    "pin", "pat",
];

/// `text` case folded, with fullwidth ASCII folded and
/// invisible format characters dropped, real separators
/// preserved: the character normalization a name is judged
/// by, shared by the stem form ([`normalize_name`]) and the
/// whole-part form, for callers that split text into name
/// parts themselves — splitting first would shred a
/// fullwidth or format-split name before the judge ever
/// sees it. Lowercasing runs first, so a Unicode case
/// equivalent of a short name (`\u{212a}ey`, `P\u{130}N`)
/// folds to the ASCII spelling before any split, and the
/// combining mark dotted capital I lowercases to drops as
/// the format character it is.
#[doc(hidden)]
pub fn fold_name_chars(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .filter_map(|c| {
            let c = match c {
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                '\u{3000}' => ' ',
                other => other,
            };
            if is_name_format_char(c) {
                None
            } else {
                Some(c)
            }
        })
        .collect()
}

#[doc(hidden)]
pub fn is_credential_name(name: &str) -> bool {
    let normalized = normalize_name(name);
    if normalized.contains(UNRESOLVABLE_NAME)
        || CREDENTIAL_NAME_STEMS
            .iter()
            .any(|candidate| normalized.contains(candidate))
    {
        return true;
    }
    // Short parts get the same character normalization as the
    // stem form before splitting, so a fullwidth,
    // format-split, or Unicode-case-spelled `pass`/`sig`
    // reads as itself. The split is on Unicode
    // non-alphanumerics, so a part carrying a non-ASCII
    // letter stays one longer part, never the short name
    // inside it.
    let folded = fold_name_chars(&decode_name_spelling(name));
    folded
        .split(|c: char| !c.is_alphanumeric())
        .any(|part| CREDENTIAL_NAME_PARTS.contains(&part))
}

/// True when `name` is exactly one of the short credential
/// names judged as whole parts (`code`, `pass`, `key`),
/// under the shared folding: a bare word of that shape is
/// ordinary prose as often as a credential name, so prose
/// detectors judge it more narrowly than a stem name.
#[doc(hidden)]
pub fn is_short_credential_name(name: &str) -> bool {
    CREDENTIAL_NAME_PARTS.contains(&normalize_name(name).as_str())
}

/// True when free text carries a credential assignment: a
/// credential stem or whole name part immediately followed
/// by a separator in the folded text — case folded,
/// fullwidth folded, separators and invisible format
/// characters dropped for stems, so `api key=`, `api.key:`
/// and `pass\u{200b}word=` read as the assignment they
/// spell, and attached punctuation (`password]value`)
/// counts as the separator it is. Short names judge as
/// whole parts of the name token before the separator,
/// never inside a longer word: `code=` and `code_id=` are
/// assignments, `barcode=` and `bypass=` are not. The
/// caller peels encoding layers first
/// ([`decode_name_spelling`]); an unresolvable name
/// sentinel in the text also counts, failing closed. This
/// is a detector for whole-leaf masking/suppression, never
/// a span redactor: over-matching only masks more.
#[doc(hidden)]
pub fn text_has_credential_assignment(text: &str) -> bool {
    if text.contains(UNRESOLVABLE_NAME) {
        return true;
    }
    // The shared folding first: case, fullwidth, and format
    // characters fold before any split, so a Unicode-case
    // or format-split name reads as itself and separators
    // survive for the whole-part judge.
    let folded = fold_name_chars(text);
    let chars: Vec<char> = folded.chars().collect();
    // Two foldings judged for stems: separators dropped
    // (`api.key=` reads `apikey=`) and attached punctuation
    // kept as a separator marker (`password]value`,
    // `token/value` read as assignments). Whitespace never
    // marks: `user not found` is prose, not an assignment.
    let mut dropped = String::new();
    let mut marked = String::new();
    for (index, &c) in chars.iter().enumerate() {
        if c.is_alphanumeric() {
            dropped.push(c);
            marked.push(c);
            continue;
        }
        if c == '=' || c == ':' {
            dropped.push(c);
            marked.push(c);
            continue;
        }
        if c.is_whitespace() || matches!(c, '-' | '_' | '.') || c == '~' {
            // Name separators glue a name together; they do
            // not separate a name from a value.
            continue;
        }
        let prev_alnum = index > 0 && chars[index - 1].is_alphanumeric();
        let next_alnum = chars
            .get(index + 1)
            .is_some_and(|next| next.is_alphanumeric());
        if prev_alnum && next_alnum {
            marked.push(':');
        }
    }
    if CREDENTIAL_NAME_STEMS.iter().any(|stem| {
        [dropped.as_str(), marked.as_str()].iter().any(|folded| {
            folded.contains(&format!("{stem}=")) || folded.contains(&format!("{stem}:"))
        })
    }) {
        return true;
    }
    // Short names: the name token before each separator,
    // judged part by part in its last word. The token runs
    // back over name characters and name separators
    // (`x-code`, `code_id`), stopping at anything else;
    // closing quotes, brackets, markdown marks, and any
    // whitespace between the name and the separator
    // (`"code"=`, `code\n=`) do not break it. Only the last
    // whitespace-delimited word judges, plus the word
    // before a compound tail (`code value=`, `session
    // id=`): a short name earlier in a sentence does not
    // make its colon an assignment (`status code 500:
    // repository`, `auth failed: repository` stay prose).
    // Attached punctuation between alphanumerics counts as
    // the separator it is (`pin;1234`, `otp,123456`); the
    // same punctuation before a space is prose punctuation
    // (`code, repository`).
    //
    // An `=` assignment judges any part of the last word.
    // A colon or attached punctuation judges stricter: the
    // short part must end the word or be followed only by
    // compound-tail parts (`code_id:`, `x-code:`), so a
    // dotted or hyphenated token carrying a short part
    // before a colon — a host, file, or error slug in
    // prose (`code.opensuse.org: 500`, `auth.log: denied`,
    // `auth-failed: repository`) — stays readable.
    const TAIL_PARTS: &[&str] = &[
        "id", "value", "phrase", "key", "code", "name", "token", "is", "was", "equals",
    ];
    let parts_of = |word: &[char]| -> Vec<String> {
        word.split(|c: &char| !c.is_alphanumeric())
            .filter(|part| !part.is_empty())
            .map(|part| part.iter().collect())
            .collect()
    };
    let word_judges = |word: &[char], strict: bool| {
        let parts = parts_of(word);
        parts.iter().enumerate().any(|(at, part)| {
            CREDENTIAL_NAME_PARTS.contains(&part.as_str())
                && (!strict
                    || parts[at + 1..]
                        .iter()
                        .all(|following| TAIL_PARTS.contains(&following.as_str())))
        })
    };
    let word_is_tail = |word: &[char]| {
        let parts = parts_of(word);
        // A tail word carries a tail part (`value-1`); a
        // bare number (`status code 500:`) is not a tail,
        // so the walk never reaches the short name before
        // a status number.
        parts.iter().any(|part| TAIL_PARTS.contains(&part.as_str()))
            && parts.iter().all(|part| {
                TAIL_PARTS.contains(&part.as_str()) || part.chars().all(|c| c.is_ascii_digit())
            })
    };
    for (index, &c) in chars.iter().enumerate() {
        let separator = c == '='
            || c == ':'
            || (!c.is_alphanumeric()
                && !c.is_whitespace()
                && !matches!(c, '-' | '_' | '.')
                && index > 0
                && chars[index - 1].is_alphanumeric()
                && chars.get(index + 1).is_some_and(|next| {
                    next.is_alphanumeric()
                        // A possessive apostrophe is prose
                        // (`code's repository`); an apostrophe
                        // before a digit separates a value.
                        && (!matches!(c, '\'' | '\u{2019}') || next.is_ascii_digit())
                }));
        if !separator {
            continue;
        }
        let strict = c != '=';
        let mut end = index;
        if c == '=' || c == ':' {
            while end > 0
                && (chars[end - 1].is_whitespace()
                    || matches!(
                        chars[end - 1],
                        '"' | '\''
                            | ']'
                            | ')'
                            | '}'
                            | '>'
                            | '*'
                            | '`'
                            | '~'
                            | ','
                            | ';'
                            | '\u{201d}'
                            | '\u{2019}'
                            | '\u{00bb}'
                    ))
            {
                end -= 1;
            }
        }
        let mut start = end;
        while start > 0 && end - start < 256 {
            let prev = chars[start - 1];
            // A sentence break ends the token: `code. value=`
            // names `value`, not the `code` before the break.
            if prev.is_whitespace() && start >= 2 && chars[start - 2] == '.' {
                break;
            }
            if prev.is_alphanumeric()
                || prev.is_whitespace()
                || matches!(prev, '-' | '_' | '.' | ':')
            {
                start -= 1;
            } else {
                break;
            }
        }
        let token = &chars[start..end];
        let words: Vec<&[char]> = token
            .split(|c: &char| c.is_whitespace())
            .filter(|word| !word.is_empty())
            .collect();
        // Judge the last word, then walk back over compound
        // tails (`code is value=`, `session id value=`),
        // judging each word the tail chain reaches.
        let mut at = words.len();
        for _ in 0..4 {
            let Some(word) = at.checked_sub(1).and_then(|index| words.get(index)) else {
                break;
            };
            if word_judges(word, strict) {
                return true;
            }
            if !word_is_tail(word) {
                break;
            }
            at -= 1;
        }
    }
    false
}

/// True when `name` is credential-bearing under the shared
/// judge. Kept as the URL pair-name entry point; the judge
/// itself peels percent-encoding layers, so pair names and
/// structured names cannot drift.
fn is_encoded_credential_name(name: &str) -> bool {
    is_credential_name(name)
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
#[doc(hidden)]
pub fn strip_userinfo_from_authority(authority: &str) -> Option<&str> {
    authority_host_start(authority).map(|start| &authority[start..])
}

/// True when `authority` carries userinfo — a literal `@`, or a
/// percent-encoded one (`%40`, `%2540`) that decodes to one. The
/// check the validators and debug guards share, so an encoded
/// userinfo cannot pass a gate the literal form would fail.
#[doc(hidden)]
pub fn authority_has_userinfo(authority: &str) -> bool {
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
/// hide the original userinfo.
#[doc(hidden)]
pub fn url_text_has_userinfo(text: &str) -> bool {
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
    // original authority.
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

use std::io::Read as _;

/// The most bytes the validator hashes (1 GiB) through
/// [`md5_of_file_capped`]: a committed file past it
/// refuses instead of streaming without bound. Callers
/// hashing a downloaded or pristine source of any size
/// use [`md5_of_file`], whose regular-file and
/// size-change guards still apply.
#[doc(hidden)]
pub const MAX_MD5_FILE_BYTES: u64 = 1 << 30;

/// The md5 of a file, streamed in 64 KiB chunks: a large file
/// never sits in memory whole. The open is the guarded one
/// the snapshot loader reads through — non-blocking and
/// without following a symlink — and the opened file must
/// be the regular file the path names before any byte is
/// read: a FIFO cannot hang the hash, a device or a link
/// to one cannot stream into it, and a file that grows or
/// shrinks while it is read refuses instead of hashing a
/// size the open never saw. The read itself is capped one
/// byte past the opened size, so growth is caught by the
/// stream, not only by the metadata. No size limit: a
/// valid source over 1 GiB hashes like any other.
#[doc(hidden)]
pub fn md5_of_file(path: &Path) -> Result<String, crate::error::Error> {
    md5_of_file_inner(path, None)
}

/// [`md5_of_file`] refusing a file over `max_bytes` from
/// its metadata, before any byte is read: the bound the
/// validator's committed-file hash carries.
#[doc(hidden)]
pub fn md5_of_file_capped(path: &Path, max_bytes: u64) -> Result<String, crate::error::Error> {
    md5_of_file_inner(path, Some(max_bytes))
}

fn md5_of_file_inner(path: &Path, max_bytes: Option<u64>) -> Result<String, crate::error::Error> {
    let invalid = |reason: &str| {
        crate::error::Error::new(
            crate::error::ErrorKind::InvalidInput,
            format!("failed to read {}: {reason}", path.display()),
        )
    };
    let file = open_file_nofollow_nonblocking(path).map_err(|e| {
        if path_is_directory(path) {
            return invalid("path is a directory");
        }
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return invalid("path is a symlink");
        }
        crate::error::Error::new(
            crate::error::ErrorKind::InternalError,
            format!("failed to read {}: {e}", path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        crate::error::Error::new(
            crate::error::ErrorKind::InternalError,
            format!("failed to read {}: {e}", path.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let link = std::fs::symlink_metadata(path).map_err(|e| {
            crate::error::Error::new(
                crate::error::ErrorKind::InternalError,
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        if (link.dev(), link.ino()) != (meta.dev(), meta.ino()) {
            return Err(invalid(
                "path does not name the file that was opened (symlink or swapped path)",
            ));
        }
    }
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid("not a regular file"));
    }
    if let Some(max_bytes) = max_bytes
        && meta.len() > max_bytes
    {
        return Err(invalid(&format!("file exceeds {max_bytes} bytes")));
    }
    let mut reader = std::io::BufReader::new(file).take(meta.len() + 1);
    let mut context = md5::Context::new();
    let mut buf = [0u8; 65536];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            crate::error::Error::new(
                crate::error::ErrorKind::InternalError,
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        if n == 0 {
            break;
        }
        total += n as u64;
        context.consume(&buf[..n]);
    }
    if total != meta.len() {
        return Err(invalid("file changed size while it was read"));
    }
    Ok(format!("{:x}", context.finalize()))
}

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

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

#[cfg(test)]
mod md5_tests {
    use super::*;

    #[test]
    fn credential_names_cover_plausible_parameter_names() {
        for name in [
            "pass",
            "authkey",
            "authKey",
            "authcode",
            "sig",
            "code",
            "phpsessid",
            "sessid",
            "csrf",
            "xsrf",
            "csrf_token",
            "hmac",
            "ticket",
            "pin",
            "pat",
            "sessionkey",
            "sessionKey",
            "passcode",
            "totp",
            // Short parts under the same normalization as stems:
            // fullwidth spelling and a format character splitting
            // the part still read as the short name.
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}",
            "pa\u{200b}ss",
            "x-\u{ff53}\u{ff49}\u{ff47}",
            "co\u{200d}de",
            // Unicode case equivalents of short names judge
            // like the ASCII spelling: the Kelvin sign folds
            // to `k`, and dotted capital I lowercases to `i`
            // plus a combining mark the folding drops.
            "\u{212a}ey",
            "P\u{130}N",
            "x-\u{212a}ey",
        ] {
            assert!(is_credential_name(name), "{name} is credential-bearing");
            let sanitized =
                sanitize_url_for_error(&format!("https://example.org/x?{name}=SECRETVALUE"));
            assert!(!sanitized.contains("SECRETVALUE"), "{name}: {sanitized}");
        }
        // Ordinary names stay readable: short stems judge as
        // whole parts, never inside a longer word.
        for name in [
            "author",
            "monkey",
            "signal",
            "barcode",
            "shipping",
            "patch",
            // Fullwidth/format spellings of the longer words stay
            // longer words, never the short part inside them.
            "\u{ff53}\u{ff49}\u{ff47}nal",
            "barco\u{200b}de",
        ] {
            assert!(
                !is_credential_name(name),
                "{name} is not credential-bearing"
            );
        }
    }

    #[test]
    fn credential_assignments_judge_short_parts_as_whole_parts() {
        // A short credential name as a whole name part before
        // the separator is an assignment, under the same
        // folding as the name judge.
        for text in [
            "code=123",
            "x-code=123",
            "code_id=123",
            "auth=123",
            "pass: 123",
            "api-key=123",
            "session_id=123",
            "code]value123",
            "\"code\"=123",
            "\u{212a}ey=123",
            "P\u{130}N=123",
            "password=123",
            "api.key=123",
            "code value=123",
            "code\n=123456",
            "code\u{a0}=123456",
            "pin;1234",
            "otp,123456",
            "code;123456",
            "code_id: 123456",
            "code_name: 123456",
            "x-code: 123456",
            "api-key: 123456",
            "`code`=123456",
            "**code**=123456",
            "code, =123456",
            "code~123456",
            "code'123456",
            "code is value=123456",
            "session id value=123456",
        ] {
            assert!(text_has_credential_assignment(text), "{text}");
        }
        // The short part inside a longer word is not an
        // assignment: the whole-part contract the name judge
        // keeps applies to free text too.
        for text in [
            "barcode=123",
            "bypass=true",
            "author=123",
            "monkey=123",
            "signal=123",
            "shipping=123",
            "barcode:value123",
            "code123=123",
            "status code 500",
            // Ordinary colon prose: a short name earlier in
            // the sentence does not make the colon an
            // assignment.
            "status code 500: repository foo",
            "exit code 1: repository unavailable",
            "auth failed: repository unavailable",
            "session expired: repository",
            "private repository: unavailable",
            "code, repository unavailable",
            // A dotted or hyphenated token carrying a short
            // part before a colon is a host, file, or error
            // slug in prose, not an assignment.
            "code.opensuse.org: 500",
            "auth.example.com: 443 unavailable",
            "auth.log: permission denied",
            "code.txt: not found",
            "session.json: corrupted",
            "key.pem: invalid format",
            "auth-failed: repository unavailable",
            "session-expired: repository",
            "code-review: repository unavailable",
            "private-repository: unavailable",
            "key-exchange: failed",
        ] {
            assert!(!text_has_credential_assignment(text), "{text}");
        }
    }

    #[test]
    fn escape_display_name_escapes_controls_and_keeps_text() {
        assert_eq!(
            escape_display_name("bad\nname\r\t\\\u{1b}[2J\u{202e}foo.spec"),
            r"bad\nname\r\t\\\u{1b}[2J\u{202e}foo.spec"
        );
        // Ordinary text, combining marks included, is itself.
        assert_eq!(escape_display_name("cafe\u{301}.spec"), "cafe\u{301}.spec");
    }

    #[test]
    fn md5_of_regular_file_hashes() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let file = dir.path().join("data");
        std::fs::write(&file, b"hello\n").expect("write");
        assert_eq!(
            md5_of_file(&file).expect("hash"),
            "b1946ac92492d2347c6235b4d2611184"
        );
    }

    #[test]
    fn md5_refuses_non_regular_and_over_cap_files() {
        let dir = tempfile::tempdir().expect("scratch dir");
        // A directory is not a regular file.
        assert!(md5_of_file(dir.path()).is_err(), "directory refuses");
        // Over the cap refuses from the metadata, before
        // any read: a sparse file past the cap is enough.
        // The cap scopes to the capped caller; the plain
        // hash carries no size limit.
        let big = dir.path().join("big");
        let file = std::fs::File::create(&big).expect("create");
        file.set_len(MAX_MD5_FILE_BYTES + 1).expect("sparse");
        drop(file);
        let error = md5_of_file_capped(&big, MAX_MD5_FILE_BYTES).expect_err("over cap refuses");
        assert_eq!(error.kind(), crate::error::ErrorKind::InvalidInput);
        let small = dir.path().join("small");
        std::fs::write(&small, b"hello\n").expect("write");
        assert!(md5_of_file_capped(&small, 5).is_err(), "small cap refuses");
        assert!(md5_of_file(&small).is_ok(), "plain hash uncapped");
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::disallowed_methods)] // test-only mkfifo; the crate has no env seam
    fn md5_refuses_fifo_symlink_and_device_without_hanging() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let fifo = dir.path().join("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo must be available to create the test FIFO");
        assert!(status.success(), "mkfifo must create the test FIFO");
        // The open is non-blocking and the type check
        // refuses before a read: no writer is needed for
        // this to return.
        assert!(md5_of_file(&fifo).is_err(), "fifo refuses");
        let link = dir.path().join("zero");
        std::os::unix::fs::symlink("/dev/zero", &link).expect("symlink");
        assert!(md5_of_file(&link).is_err(), "symlink refuses");
        assert!(
            md5_of_file(Path::new("/dev/zero")).is_err(),
            "device refuses"
        );
        // A symlink to a regular file refuses too: the
        // hash names the file the path names, never a
        // target outside it.
        let data = dir.path().join("data");
        std::fs::write(&data, b"hello\n").expect("write");
        let data_link = dir.path().join("data-link");
        std::os::unix::fs::symlink(&data, &data_link).expect("symlink");
        assert!(md5_of_file(&data_link).is_err(), "file symlink refuses");
    }
}
