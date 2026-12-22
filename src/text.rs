//! Mixed-encoding text: valid UTF-8 with legacy-encoded runs, transcoded to the characters they are.

/// Guess the legacy encoding of bytes that are not valid UTF-8, or `None` when the input is valid UTF-8.
pub(crate) fn guess_legacy_encoding(bytes: &[u8]) -> Option<&'static encoding_rs::Encoding> {
    if std::str::from_utf8(bytes).is_ok() {
        return None;
    }
    let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Deny);
    detector.feed(bytes, true);
    Some(detector.guess(None, chardetng::Utf8Detection::Allow))
}

/// Decode `bytes` with one legacy encoding, reporting whether the decoder substituted U+FFFD.
pub(crate) fn decode_with(
    bytes: &[u8],
    encoding: &'static encoding_rs::Encoding,
) -> (String, bool) {
    let (decoded, _, had_errors) = encoding.decode(bytes);
    (decoded.into_owned(), had_errors)
}

/// Decode bytes mixing valid UTF-8 with legacy-encoded bytes, reporting U+FFFD substitutions. Valid UTF-8 passes through; a line the guess decodes cleanly transcodes whole (multi-byte characters span bytes slicing would destroy), unless a single-byte guess meets valid multi-byte UTF-8 — then valid spans stay verbatim and each invalid run decodes with the guess.
pub(crate) fn decode_mixed(
    bytes: &[u8],
    guessed: &'static encoding_rs::Encoding,
) -> (String, bool) {
    // Fully valid UTF-8 is never re-decoded: its bytes can decode cleanly as half-width katakana in Shift_JIS.
    if let Ok(text) = std::str::from_utf8(bytes) {
        return (text.to_string(), false);
    }
    let (decoded, _, had_errors) = guessed.decode(bytes);
    if !had_errors && (guessed_can_error(guessed) || !contains_valid_multibyte_utf8(bytes)) {
        return (decoded.into_owned(), false);
    }
    let mut out = String::new();
    let mut had_replacement = false;
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                // The prefix is valid UTF-8 by construction, so this is verbatim.
                out.push_str(&String::from_utf8_lossy(&rest[..valid_up_to]));
                let skip = match err.error_len() {
                    Some(len) => len,
                    None => rest.len() - valid_up_to,
                };
                let (decoded, had_errors) =
                    decode_with(&rest[valid_up_to..valid_up_to + skip], guessed);
                had_replacement |= had_errors;
                out.push_str(&decoded);
                rest = &rest[valid_up_to + skip..];
            }
        }
    }
    (out, had_replacement)
}

/// Whether the guessed encoding can report a decode error at all (a single-byte encoding maps every byte, so a clean decode vouches for nothing there).
pub(crate) fn guessed_can_error(encoding: &'static encoding_rs::Encoding) -> bool {
    encoding.decode(b"\x82").2
}

/// Whether `bytes` hold a valid multi-byte UTF-8 sequence anywhere (a byte >= 0x80 inside valid UTF-8 belongs to a multi-byte character; ASCII-only and invalid bytes do not count).
pub(crate) fn contains_valid_multibyte_utf8(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    while let Err(err) = std::str::from_utf8(rest) {
        if rest[..err.valid_up_to()].iter().any(|&byte| byte >= 0x80) {
            return true;
        }
        match err.error_len() {
            Some(len) => rest = &rest[err.valid_up_to() + len..],
            // A truncated sequence at the end holds no complete multi-byte character.
            None => return false,
        }
    }
    rest.iter().any(|&byte| byte >= 0x80)
}

/// Detect UTF-16 without a BOM from the NUL pattern: ASCII-heavy UTF-16LE carries a NUL at every odd byte, UTF-16BE at every even byte, and a text file never holds NULs otherwise, so a file at least a quarter NULs, with the NULs almost all on one parity, is UTF-16.
fn detect_utf16_without_bom(bytes: &[u8]) -> Option<&'static encoding_rs::Encoding> {
    if bytes.len() < 4 {
        return None;
    }
    let (mut even, mut odd) = (0, 0);
    for (i, &byte) in bytes.iter().enumerate() {
        if byte == 0 {
            if i % 2 == 0 {
                even += 1;
            } else {
                odd += 1;
            }
        }
    }
    let total = even + odd;
    if total * 4 < bytes.len() {
        return None;
    }
    if odd * 10 >= total * 9 {
        Some(encoding_rs::UTF_16LE)
    } else if even * 10 >= total * 9 {
        Some(encoding_rs::UTF_16BE)
    } else {
        None
    }
}

/// What the BOM/UTF-16 preamble of a text input says; the policy is shared with `.changes` normalization.
pub(crate) enum TextPreamble<'a> {
    /// A UTF-32 BOM: no UTF-32 decoder here, so the bytes are never misread as UTF-16.
    Utf32(&'a [u8]),
    /// A UTF-16 input (BOM, NUL pattern, or chardetng guess): decode whole, never split on `\n` bytes.
    Utf16(&'static encoding_rs::Encoding, &'a [u8]),
    /// Anything else, with a UTF-8 BOM stripped, plus the whole-input legacy guess.
    Plain(&'a [u8], Option<&'static encoding_rs::Encoding>),
}

/// Split the BOM/UTF-16 preamble off `bytes`: a UTF-8 BOM is stripped, a UTF-32 BOM is guarded, and UTF-16 is detected whole before any per-line decode.
pub(crate) fn split_text_preamble(bytes: &[u8]) -> TextPreamble<'_> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.starts_with(b"\xFF\xFE\x00\x00") || bytes.starts_with(b"\x00\x00\xFE\xFF") {
        return TextPreamble::Utf32(bytes);
    }
    let guessed = guess_legacy_encoding(bytes);
    if bytes.starts_with(b"\xFF\xFE") {
        return TextPreamble::Utf16(encoding_rs::UTF_16LE, &bytes[2..]);
    }
    if bytes.starts_with(b"\xFE\xFF") {
        return TextPreamble::Utf16(encoding_rs::UTF_16BE, &bytes[2..]);
    }
    if let Some(encoding) = detect_utf16_without_bom(bytes) {
        return TextPreamble::Utf16(encoding, bytes);
    }
    if let Some(encoding) = guessed
        && (encoding == encoding_rs::UTF_16LE || encoding == encoding_rs::UTF_16BE)
    {
        return TextPreamble::Utf16(encoding, bytes);
    }
    TextPreamble::Plain(bytes, guessed)
}

/// Why a checked text decode refused the bytes. The display
/// decode substitutes U+FFFD instead; the checked decode is for
/// content a caller validates or writes back, where a substituted
/// character must not pass as the file's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextDecodeError {
    /// The bytes are not valid UTF-8 where UTF-8 is required;
    /// the offset of the first invalid byte.
    InvalidUtf8 { valid_up_to: usize },
    /// A legacy-encoded input holds bytes the guessed encoding
    /// cannot decode without substituting U+FFFD.
    UndecodableLegacy,
    /// A UTF-32 BOM: there is no UTF-32 decoder here, so the
    /// bytes are refused instead of being misread as UTF-16.
    UnsupportedUtf32,
}

impl TextDecodeError {
    /// The public error kind for this refusal, so a caller
    /// distinguishes undecodable content from an unsupported
    /// encoding by kind, never by message text.
    pub(crate) fn error_kind(self) -> crate::error::ErrorKind {
        match self {
            TextDecodeError::InvalidUtf8 { .. } | TextDecodeError::UndecodableLegacy => {
                crate::error::ErrorKind::UndecodableContent
            }
            TextDecodeError::UnsupportedUtf32 => {
                crate::error::ErrorKind::UnsupportedContentEncoding
            }
        }
    }
}

impl std::fmt::Display for TextDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TextDecodeError::InvalidUtf8 { valid_up_to } => write!(
                f,
                "is not valid UTF-8 (first invalid byte at offset {valid_up_to})"
            ),
            TextDecodeError::UndecodableLegacy => {
                write!(f, "has bytes no known encoding decodes")
            }
            TextDecodeError::UnsupportedUtf32 => {
                write!(f, "is UTF-32, which is not supported")
            }
        }
    }
}

/// Decode bytes that are valid UTF-8 or legacy-encoded text: the shared entry point for reading a server text file that may not be UTF-8 (a `.changes` file). UTF-16 decodes whole; anything else decodes per line, so a valid UTF-8 line is never rewritten by the legacy guess. Bytes no encoding decodes substitute U+FFFD: this is the display read, and [`decode_legacy_text_checked`] is the fail-closed form.
pub(crate) fn decode_legacy_text(bytes: &[u8]) -> String {
    decode_legacy_text_inner(bytes).0
}

/// [`decode_legacy_text`], fail-closed: a UTF-32 input is
/// [`TextDecodeError::UnsupportedUtf32`] and bytes the decoder
/// would substitute U+FFFD for are
/// [`TextDecodeError::UndecodableLegacy`], never text carrying a
/// replacement character the file does not hold. A single-byte
/// legacy encoding maps every byte, so a Latin-1 or
/// Windows-1252 file always decodes; the refusal fires where the
/// decoder itself reports the substitution (a truncated UTF-16
/// file, an invalid multi-byte sequence).
pub(crate) fn decode_legacy_text_checked(bytes: &[u8]) -> Result<String, TextDecodeError> {
    let (text, error) = decode_legacy_text_inner(bytes);
    match error {
        Some(error) => Err(error),
        None => Ok(text),
    }
}

/// The one legacy decode both forms share: the text, plus the
/// refusal the checked form reports for the same bytes.
fn decode_legacy_text_inner(bytes: &[u8]) -> (String, Option<TextDecodeError>) {
    match split_text_preamble(bytes) {
        TextPreamble::Utf32(bytes) => (
            String::from_utf8_lossy(bytes).into_owned(),
            Some(TextDecodeError::UnsupportedUtf32),
        ),
        TextPreamble::Utf16(encoding, input) => {
            let (decoded, _, had_errors) = encoding.decode(input);
            (
                decoded.into_owned(),
                had_errors.then_some(TextDecodeError::UndecodableLegacy),
            )
        }
        TextPreamble::Plain(bytes, guessed) => {
            let mut had_errors = false;
            let text = bytes
                .split(|&byte| byte == b'\n')
                .map(|line| match guessed {
                    Some(encoding) => {
                        let (decoded, line_had_errors) = decode_mixed(line, encoding);
                        had_errors |= line_had_errors;
                        decoded
                    }
                    None => String::from_utf8_lossy(line).into_owned(),
                })
                .collect::<Vec<_>>()
                .join("\n");
            (
                text,
                had_errors.then_some(TextDecodeError::UndecodableLegacy),
            )
        }
    }
}

/// Decode a package file's bytes by suffix, display form: a
/// `.changes` file transcodes legacy bytes to UTF-8, a `.spec`
/// file reads lossy, and any other file must be valid UTF-8.
/// The one suffix policy every raw package-text read shares
/// (`cat`, the expanded and authenticated reads, the diff, the
/// git-tree view), so the same bytes read as the same text on
/// every route. The snapshot reads are not this: they normalize
/// `.changes` content for validation instead of carrying it raw.
pub(crate) fn decode_package_text(file: &str, bytes: &[u8]) -> Result<String, TextDecodeError> {
    if has_suffix_ci(file, ".changes") {
        Ok(decode_legacy_text(bytes))
    } else if has_suffix_ci(file, ".spec") {
        Ok(String::from_utf8_lossy(bytes).into_owned())
    } else {
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|err| TextDecodeError::InvalidUtf8 {
                valid_up_to: err.valid_up_to(),
            })
    }
}

/// [`decode_package_text`], fail-closed: a `.changes` file
/// transcodes through [`decode_legacy_text_checked`] and every
/// other file — a `.spec` included — must be valid UTF-8. For
/// content a caller validates: a replacement character must not
/// pass as the file's text, so undecodable or unsupported bytes
/// refuse instead of reading lossy.
pub(crate) fn decode_package_text_checked(
    file: &str,
    bytes: &[u8],
) -> Result<String, TextDecodeError> {
    if has_suffix_ci(file, ".changes") {
        decode_legacy_text_checked(bytes)
    } else {
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|err| TextDecodeError::InvalidUtf8 {
                valid_up_to: err.valid_up_to(),
            })
    }
}

/// Decode bytes mixing valid UTF-8 with Windows-1252 runs, as a build log does: valid UTF-8 passes through, each invalid run decodes as Windows-1252, and bytes Windows-1252 leaves undefined substitute U+FFFD (read-only display text, never written back). A BOM'd UTF-16 input decodes whole, and a UTF-32 BOM falls back to lossy (never misread as UTF-16). BOM-less UTF-16 is deliberately out of scope: this decodes windows as well as whole logs, and a window can start at an odd offset, which flips the NUL parity a BOM-less detector reads as the LE/BE signal — a NUL-pattern guard would misdecode half the windows, so only the BOM is trusted.
pub(crate) fn decode_mixed_utf8(bytes: &[u8]) -> String {
    if bytes.starts_with(b"\xFF\xFE\x00\x00") || bytes.starts_with(b"\x00\x00\xFE\xFF") {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        let (decoded, _, _) = encoding_rs::UTF_16LE.decode(rest);
        return decoded.into_owned();
    }
    if let Some(rest) = bytes.strip_prefix(b"\xFE\xFF") {
        let (decoded, _, _) = encoding_rs::UTF_16BE.decode(rest);
        return decoded.into_owned();
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                // The prefix is valid UTF-8 by construction, so this is verbatim.
                out.push_str(&String::from_utf8_lossy(&rest[..valid_up_to]));
                let len = match err.error_len() {
                    Some(len) => len,
                    // A truncated sequence at the end: the rest of the input is the run.
                    None => rest.len() - valid_up_to,
                };
                let (decoded, _, _) =
                    encoding_rs::WINDOWS_1252.decode(&rest[valid_up_to..valid_up_to + len]);
                // encoding_rs maps the five bytes Windows-1252 leaves undefined to C1 controls; the log keeps the U+FFFD reading instead.
                for c in decoded.chars() {
                    out.push(match c {
                        '\u{0081}' | '\u{008d}' | '\u{008f}' | '\u{0090}' | '\u{009d}' => {
                            '\u{fffd}'
                        }
                        c => c,
                    });
                }
                rest = &rest[valid_up_to + len..];
            }
        }
    }
    out
}

/// Whether `text` says anything: at least one character that is
/// neither whitespace, a control character, nor a zero-width /
/// format character (U+00AD, U+061C, U+180E, U+200B-U+200F,
/// U+202A-U+202E, U+2060-U+2064, U+2066-U+206F, U+FFF9-U+FFFB,
/// U+E0001, U+E0020-U+E007F, U+FEFF). `str::trim` strips Unicode
/// whitespace only, so a reason made of zero-width characters
/// passes an emptiness check while saying nothing; the review
/// guards use this instead.
pub(crate) fn has_visible_content(text: &str) -> bool {
    text.chars().any(|c| {
        !c.is_whitespace()
            && !c.is_control()
            && !matches!(
                c,
                '\u{00ad}'
                    | '\u{061c}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206f}'
                    | '\u{fff9}'..='\u{fffb}'
                    | '\u{e0001}'
                    | '\u{e0020}'..='\u{e007f}'
                    | '\u{feff}'
            )
    })
}

/// Whether `file` ends with `suffix`, case-insensitively: file-type
/// matching by suffix ignores case, so a `.CHANGES` upload is the
/// same file as a `.changes` one.
pub(crate) fn has_suffix_ci(file: &str, suffix: &str) -> bool {
    file.get(file.len().saturating_sub(suffix.len())..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Whether `text` mentions `id` as a standalone reference:
/// case-insensitive, with a non-alphanumeric char (or the start)
/// before it and a non-alphanumeric char (or the end) after it. A
/// longer id merely starting with this one (`CVE-2026-123456` for
/// `CVE-2026-12345`, `boo#1234` for `boo#123`) does not count, and
/// neither does the id inside a longer token (`XCVE-2026-12345`) —
/// a trailing letter is a longer token too (`CVE-2026-12345a`,
/// `boo#123a`). A zero-padded citation names the same id
/// (`CVE-2026-012345` is `CVE-2026-12345`): leading zeros are
/// stripped from both sides before matching. Shared by the
/// changelog completeness check and `changelog_names_cve`, so the
/// library check and the SR-filing gate agree on what counts as a
/// mention.
/// The digit run of a CVE/bug id starting at `rest`, if any:
/// (bytes of the id's prefix up to the digits, number of digits).
/// `cve-YYYY-N...` needs a four-digit year; `boo#`/`bsc#`/`bnc#`/`gh#`
/// need only the prefix. This is the same token shape
/// `full_cve_ids` scans for, not a new parser.
fn ref_digit_run(rest: &[u8]) -> Option<(usize, usize)> {
    // Prefixes match case-insensitively: a citation may spell the
    // id `CVE-2026-012345` or `cve-2026-012345`, and the digit run
    // is the same either way.
    if rest.len() > 9 && rest[..4].eq_ignore_ascii_case(b"cve-") {
        let year = &rest[4..8];
        if year.iter().all(|b| b.is_ascii_digit()) && rest[8] == b'-' {
            let run = rest[9..].iter().take_while(|b| b.is_ascii_digit()).count();
            if run > 0 {
                return Some((9, run));
            }
        }
        return None;
    }
    for prefix in [b"boo#".as_slice(), b"bsc#", b"bnc#", b"gh#"] {
        if rest.len() > prefix.len()
            && rest[..prefix.len()].eq_ignore_ascii_case(prefix)
            && rest[prefix.len()].is_ascii_digit()
        {
            let run = rest[prefix.len()..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            return Some((prefix.len(), run));
        }
    }
    None
}

/// Strip leading zeros from CVE/bug ids in text, so a
/// zero-padded citation (`CVE-2026-012345`, `boo#00123`) names the
/// canonical id. Only digit runs directly after a `cve-YYYY-` or
/// `boo#`/`bsc#`/`bnc#`/`gh#` prefix are rewritten; anything else passes
/// through untouched, so the boundary rule is unchanged. The prefix
/// itself matches case-insensitively and is emitted in canonical
/// lowercase, so a re-cased id compares equal as a word — the id
/// sets already compare case-insensitively (`full_cve_ids`
/// uppercases, `bug_refs` lowercases), and the words must too.
/// The scan only copies or drops ASCII bytes, so the output is
/// valid UTF-8 whenever the input is.
pub(crate) fn canonicalize_ref_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match ref_digit_run(&bytes[i..]) {
            Some((prefix, run)) => {
                // Emit the prefix in canonical lowercase: a
                // re-cased id (`BOO#00123`) names the same word as
                // its usual spelling (`boo#123`).
                out.extend(bytes[i..i + prefix].iter().map(|b| b.to_ascii_lowercase()));
                let mut digits = &bytes[i + prefix..i + prefix + run];
                while digits.len() > 1 && digits[0] == b'0' {
                    digits = &digits[1..];
                }
                out.extend_from_slice(digits);
                i += prefix + run;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

/// The canonical form of one CVE/bug id: the same id with its
/// leading zeros stripped (`CVE-2026-012345` is `CVE-2026-12345`,
/// `boo#00123` is `boo#123`). Padding is insignificant everywhere
/// ids are compared — `mentions_standalone_id` already strips it on
/// both sides — so the id sets `line_ids` builds for the near-match
/// must use this same form, or a re-headed entry that changes only
/// the padding would not near-match its target entry and its old
/// citation would satisfy the expected-refs check. Anything without
/// a recognized id shape passes through unchanged; an all-zero
/// number keeps a single `0`, so two all-zero spellings of one id
/// still compare equal.
pub(crate) fn canonical_ref_id(id: &str) -> String {
    let lower = id.to_ascii_lowercase();
    let Some((prefix, run)) = ref_digit_run(lower.as_bytes()) else {
        return id.to_string();
    };
    let mut digits = &lower[prefix..prefix + run];
    while digits.len() > 1 && digits.starts_with('0') {
        digits = &digits[1..];
    }
    format!("{}{}", &id[..prefix], digits)
}

pub(crate) fn mentions_standalone_id(text: &str, id: &str) -> bool {
    // An empty id matches at every position without advancing the
    // scan, so refuse it instead of looping forever: an empty
    // expected id is a caller error, never a mention.
    if id.is_empty() {
        return false;
    }
    let haystack = canonicalize_ref_tokens(&text.to_ascii_lowercase());
    let needle = canonicalize_ref_tokens(&id.to_ascii_lowercase());
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(&needle) {
        let match_start = start + pos;
        let after = match_start + needle.len();
        let leading_ok =
            match_start == 0 || !haystack.as_bytes()[match_start - 1].is_ascii_alphanumeric();
        let trailing_ok =
            after >= haystack.len() || !haystack.as_bytes()[after].is_ascii_alphanumeric();
        if leading_ok && trailing_ok {
            return true;
        }
        start = after;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_standalone_id_refuses_an_empty_id_without_hanging() {
        assert!(!mentions_standalone_id("abc", ""));
        assert!(!mentions_standalone_id("", ""));
        assert!(mentions_standalone_id(
            "Fix CVE-2026-12345.",
            "CVE-2026-12345"
        ));
        assert!(!mentions_standalone_id(
            "Fix CVE-2026-12345a.",
            "CVE-2026-12345"
        ));
        // A zero-padded citation names the canonical id, on either side.
        assert!(mentions_standalone_id(
            "Fix CVE-2026-012345.",
            "CVE-2026-12345"
        ));
        assert!(mentions_standalone_id(
            "Fix CVE-2026-12345.",
            "CVE-2026-012345"
        ));
        assert!(mentions_standalone_id("Fix boo#001234567.", "boo#1234567"));
        assert!(!mentions_standalone_id(
            "Fix CVE-2026-012345a.",
            "CVE-2026-12345"
        ));
        // A mention at the very start has no leading character
        // to check.
        assert!(mentions_standalone_id("CVE-2026-12345.", "CVE-2026-12345"));
    }

    #[test]
    fn canonical_ref_id_strips_leading_zeros() {
        assert_eq!(canonical_ref_id("CVE-2026-012345"), "CVE-2026-12345");
        assert_eq!(canonical_ref_id("CVE-2026-12345"), "CVE-2026-12345");
        assert_eq!(canonical_ref_id("boo#00123"), "boo#123");
        assert_eq!(canonical_ref_id("bsc#000123456"), "bsc#123456");
        assert_eq!(canonical_ref_id("bnc#00001"), "bnc#1");
        assert_eq!(canonical_ref_id("gh#007"), "gh#7");
        assert_eq!(canonical_ref_id("CVE-2026-0000"), "CVE-2026-0");
        assert_eq!(canonical_ref_id("not-an-id"), "not-an-id");
        // A bare prefix and a non-digit tail name no id and
        // pass through whole.
        assert_eq!(canonical_ref_id("boo#"), "boo#");
        assert_eq!(canonical_ref_id("gh#"), "gh#");
        assert_eq!(canonical_ref_id("CVE-2026-x"), "CVE-2026-x");
    }

    #[test]
    fn canonicalize_ref_tokens_emits_the_prefix_in_canonical_lowercase() {
        // OCR NO-GO on 099a5cc: the prefix is emitted lowercase
        // so a re-cased id compares equal as a word, matching the
        // id sets (full_cve_ids uppercases, bug_refs lowercases).
        // Anything that is not a reference token passes through
        // with its case untouched.
        assert_eq!(
            canonicalize_ref_tokens("Fix CVE-2026-012345 BOO#00123."),
            "Fix cve-2026-12345 boo#123."
        );
        assert_eq!(
            canonicalize_ref_tokens("nothing to rewrite here"),
            "nothing to rewrite here"
        );
        // An all-zero number keeps a single `0`.
        assert_eq!(canonicalize_ref_tokens("CVE-2026-0000"), "cve-2026-0");
        assert_eq!(canonicalize_ref_tokens("boo#000"), "boo#0");
        // The CVE shape needs a four-digit year and the dash:
        // either one missing leaves the token untouched.
        assert_eq!(canonicalize_ref_tokens("cve-2026x0123"), "cve-2026x0123");
        assert_eq!(canonicalize_ref_tokens("cve-abcd-0123"), "cve-abcd-0123");
    }

    #[test]
    fn visible_content_refuses_empty_and_whitespace_only() {
        assert!(!has_visible_content(""));
        assert!(!has_visible_content(" "));
        assert!(!has_visible_content("  \n\t "));
    }

    #[test]
    fn visible_content_refuses_zero_width_only() {
        assert!(!has_visible_content("\u{200b}"));
        assert!(!has_visible_content("\u{feff}"));
        assert!(!has_visible_content("\u{200b}\u{200c}\u{200d} \u{feff}"));
        assert!(!has_visible_content("\u{2060}"));
        assert!(!has_visible_content("\u{2061}"));
        assert!(!has_visible_content("\u{206a}"));
        assert!(!has_visible_content("\u{fff9}"));
        assert!(!has_visible_content("\u{e0020}"));
    }

    #[test]
    fn visible_content_accepts_text_with_visible_characters() {
        assert!(has_visible_content("looks good"));
        assert!(has_visible_content("  looks good  "));
        assert!(has_visible_content("\u{200b}ok"));
    }

    #[test]
    fn mixed_utf8_passes_valid_utf8_through_unchanged() {
        let text = "Tomáš Chvátal — café\n";
        assert_eq!(decode_mixed_utf8(text.as_bytes()), text);
    }

    #[test]
    fn mixed_utf8_decodes_a_latin1_line() {
        assert_eq!(
            decode_mixed_utf8(b"Tom\xe1s Chv\xe1tal\n"),
            "Tom\u{e1}s Chv\u{e1}tal\n"
        );
    }

    #[test]
    fn mixed_utf8_keeps_a_utf8_half_and_decodes_a_latin1_half() {
        let mut bytes = "café ".as_bytes().to_vec();
        bytes.extend_from_slice(b"Tom\xe1s\n");
        assert_eq!(decode_mixed_utf8(&bytes), "café Tom\u{e1}s\n");
    }

    #[test]
    fn mixed_utf8_decodes_windows_1252_punctuation() {
        assert_eq!(decode_mixed_utf8(b"\x93quote\x94"), "\u{201c}quote\u{201d}");
        assert_eq!(decode_mixed_utf8(b"\x80"), "\u{20ac}");
        assert_eq!(decode_mixed_utf8(b"\x9a"), "\u{0161}");
    }

    #[test]
    fn mixed_utf8_replaces_undefined_windows_1252_bytes() {
        assert_eq!(decode_mixed_utf8(b"\x81"), "\u{fffd}");
        assert_eq!(decode_mixed_utf8(b"a\x8db"), "a\u{fffd}b");
    }

    #[test]
    fn mixed_utf8_decodes_a_bomd_utf16le_log() {
        let mut bytes = b"\xFF\xFE".to_vec();
        bytes.extend_from_slice(
            &"hello\n"
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<_>>(),
        );
        assert_eq!(decode_mixed_utf8(&bytes), "hello\n");
    }

    #[test]
    fn mixed_utf8_decodes_a_bomd_utf16be_log() {
        let mut bytes = b"\xFE\xFF".to_vec();
        bytes.extend_from_slice(
            &"hello\n"
                .encode_utf16()
                .flat_map(|u| u.to_be_bytes())
                .collect::<Vec<_>>(),
        );
        assert_eq!(decode_mixed_utf8(&bytes), "hello\n");
    }

    #[test]
    fn mixed_utf8_does_not_misread_a_utf32_bom_as_utf16() {
        // UTF-32 reads lossy, never as UTF-16: stripping FF FE would read U+6100, not "a".
        assert_eq!(
            decode_mixed_utf8(b"\xFF\xFE\x00\x00a\x00\x00\x00"),
            "\u{fffd}\u{fffd}\u{0}\u{0}a\u{0}\u{0}\u{0}"
        );
    }

    #[test]
    fn mixed_utf8_leaves_bomless_utf16_on_the_mixed_path() {
        // Deliberate exclusion: no BOM, no NUL-pattern guard — valid UTF-8 passes through.
        assert_eq!(
            decode_mixed_utf8(b"h\x00e\x00l\x00l\x00o\x00"),
            "h\u{0}e\u{0}l\u{0}l\u{0}o\u{0}"
        );
    }

    #[test]
    fn mixed_utf8_decodes_a_truncated_tail_as_windows_1252() {
        assert_eq!(decode_mixed_utf8(b"abc\xc3"), "abc\u{c3}");
        assert_eq!(decode_mixed_utf8(b"a\xc3"), "a\u{c3}");
    }

    #[test]
    fn mixed_utf8_decodes_an_empty_input() {
        assert_eq!(decode_mixed_utf8(b""), "");
    }

    #[test]
    fn mixed_utf8_decodes_a_large_input_with_an_invalid_run_in_the_middle() {
        let mut bytes = vec![b'a'; 512 * 1024];
        bytes.extend_from_slice(b"Tom\xe1s\n");
        bytes.extend_from_slice(&vec![b'b'; 512 * 1024]);
        let decoded = decode_mixed_utf8(&bytes);
        assert!(decoded.starts_with(&"a".repeat(512 * 1024)));
        assert!(decoded.contains("Tom\u{e1}s\n"));
        assert!(decoded.ends_with(&"b".repeat(512 * 1024)));
    }

    #[test]
    fn legacy_text_keeps_a_valid_utf8_line_in_a_shift_jis_file() {
        let mut bytes = "café\n".as_bytes().to_vec();
        let japanese = b"\x93\xfa\x96\x7b\x8c\xea\x82\xc5\x82\xb7\n";
        bytes.extend_from_slice(japanese);
        bytes.extend_from_slice(japanese);
        bytes.extend_from_slice(japanese);
        assert_eq!(
            decode_legacy_text(&bytes),
            "café\n日本語です\n日本語です\n日本語です\n"
        );
    }

    #[test]
    fn legacy_text_strips_a_utf8_bom() {
        assert_eq!(decode_legacy_text(b"\xEF\xBB\xBFhello\n"), "hello\n");
    }

    #[test]
    fn legacy_text_decodes_utf16_with_a_bom() {
        let mut le = b"\xFF\xFE".to_vec();
        le.extend("hello\n".encode_utf16().flat_map(|unit| unit.to_le_bytes()));
        assert_eq!(decode_legacy_text(&le), "hello\n");
        let mut be = b"\xFE\xFF".to_vec();
        be.extend("hello\n".encode_utf16().flat_map(|unit| unit.to_be_bytes()));
        assert_eq!(decode_legacy_text(&be), "hello\n");
    }

    #[test]
    fn legacy_text_decodes_bom_less_utf16() {
        let bytes: Vec<u8> = "hello\n"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        assert_eq!(decode_legacy_text(&bytes), "hello\n");
    }

    #[test]
    fn checked_legacy_text_transcodes_latin1_and_windows_1252() {
        assert_eq!(
            decode_legacy_text_checked(b"Fix the th\xe9\n").unwrap(),
            "Fix the th\u{e9}\n"
        );
        // Windows-1252 punctuation a Latin-1 reading would leave
        // as controls: the guess transcodes the characters held.
        assert_eq!(
            decode_legacy_text_checked(b"\x93quote\x94 \x80\n").unwrap(),
            "\u{201c}quote\u{201d} \u{20ac}\n"
        );
    }

    #[test]
    fn checked_legacy_text_refuses_utf32_and_truncated_utf16() {
        let mut utf32 = vec![0xFF, 0xFE, 0x00, 0x00];
        for ch in "ab\n".chars() {
            utf32.extend((ch as u32).to_le_bytes());
        }
        assert_eq!(
            decode_legacy_text_checked(&utf32),
            Err(TextDecodeError::UnsupportedUtf32)
        );
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend("ab\n".encode_utf16().flat_map(|unit| unit.to_le_bytes()));
        utf16.push(0x61);
        assert_eq!(
            decode_legacy_text_checked(&utf16),
            Err(TextDecodeError::UndecodableLegacy)
        );
        // The display form still reads both, lossy: the refusal
        // is the checked form's alone.
        assert!(decode_legacy_text(&utf32).contains('\u{FFFD}'));
        assert!(decode_legacy_text(&utf16).contains('\u{FFFD}'));
    }

    #[test]
    fn checked_legacy_text_transcodes_and_refuses_multi_byte_legacy() {
        // A Shift_JIS body long enough to place transcodes; the
        // same body with an invalid byte refuses through the
        // per-line decode, not only the UTF-16 path.
        let line: &[u8] = b"\x93\xfa\x96\x7b\x8c\xea\x82\xc5\x82\xb7\n";
        let mut bytes = Vec::new();
        for _ in 0..40 {
            bytes.extend_from_slice(line);
        }
        let text = decode_legacy_text_checked(&bytes).unwrap();
        assert!(text.starts_with("\u{65e5}\u{672c}\u{8a9e}\u{3067}\u{3059}\n"));
        // Two undecodable lines refuse the same way: the
        // refusal accumulates over lines, it does not toggle.
        bytes.extend_from_slice(b"\xff\n\xff\n");
        assert_eq!(
            decode_legacy_text_checked(&bytes),
            Err(TextDecodeError::UndecodableLegacy)
        );
    }

    #[test]
    fn package_text_checked_refuses_a_lossy_spec() {
        // Display reads a non-UTF8 `.spec` lossy; checked refuses
        // it, and a legacy `.changes` transcodes on both.
        assert_eq!(
            decode_package_text("foo.spec", b"# bar\xff\n").unwrap(),
            "# bar\u{fffd}\n"
        );
        assert_eq!(
            decode_package_text_checked("foo.spec", b"# bar\xff\n"),
            Err(TextDecodeError::InvalidUtf8 { valid_up_to: 5 })
        );
        assert_eq!(
            decode_package_text_checked("foo.CHANGES", b"Fix the th\xe9\n").unwrap(),
            "Fix the th\u{e9}\n"
        );
        assert_eq!(
            decode_package_text("foo.tar.gz", b"\xff"),
            Err(TextDecodeError::InvalidUtf8 { valid_up_to: 0 })
        );
        // Positive checked reads: a valid `.spec` and a generic
        // file read as their text, not only `.changes`.
        assert_eq!(
            decode_package_text_checked("foo.spec", b"Name: foo\n").unwrap(),
            "Name: foo\n"
        );
        assert_eq!(
            decode_package_text_checked("_service", b"<services/>\n").unwrap(),
            "<services/>\n"
        );
    }

    #[test]
    fn decode_with_reports_the_text_and_whether_it_substituted() {
        assert_eq!(
            decode_with(b"abc", encoding_rs::WINDOWS_1252),
            ("abc".to_string(), false)
        );
        assert_eq!(
            decode_with(
                b"\x93\xfa\x96\x7b\x8c\xea\x82\xc5\x82\xb7",
                encoding_rs::SHIFT_JIS
            ),
            (
                "\u{65e5}\u{672c}\u{8a9e}\u{3067}\u{3059}".to_string(),
                false
            )
        );
        assert_eq!(
            decode_with(b"\x82", encoding_rs::SHIFT_JIS),
            ("\u{fffd}".to_string(), true)
        );
    }

    #[test]
    fn decode_mixed_keeps_valid_utf8_spans_under_a_single_byte_guess() {
        // The guess decodes the whole input cleanly, but a
        // single-byte guess meeting valid multi-byte UTF-8
        // keeps the valid span verbatim instead of mangling it.
        let mut bytes = "café ".as_bytes().to_vec();
        bytes.extend_from_slice(b"Tom\xe1s");
        assert_eq!(
            decode_mixed(&bytes, encoding_rs::WINDOWS_1252),
            ("café Tom\u{e1}s".to_string(), false)
        );
        // A truncated UTF-8 tail under a multi-byte guess
        // substitutes once, for the tail alone.
        assert_eq!(
            decode_mixed(b"a\xe0", encoding_rs::SHIFT_JIS),
            ("a\u{fffd}".to_string(), true)
        );
        // Two undecodable runs both report: the flag
        // accumulates, it does not toggle back off.
        assert_eq!(
            decode_mixed(b"\x82a\x82", encoding_rs::SHIFT_JIS),
            ("\u{fffd}a\u{fffd}".to_string(), true)
        );
    }

    #[test]
    fn guessed_can_error_and_multibyte_scan_read_their_inputs() {
        // A single-byte encoding maps every byte; a multi-byte
        // one reports the lone lead byte.
        assert!(!guessed_can_error(encoding_rs::WINDOWS_1252));
        assert!(guessed_can_error(encoding_rs::SHIFT_JIS));
        assert!(guessed_can_error(encoding_rs::UTF_16LE));
        assert!(contains_valid_multibyte_utf8("café".as_bytes()));
        assert!(!contains_valid_multibyte_utf8(b"abc"));
        assert!(!contains_valid_multibyte_utf8(b"Tom\xe1s"));
        assert!(!contains_valid_multibyte_utf8(b"abc\xff"));
        assert!(!contains_valid_multibyte_utf8(b"abc\xc3"));
        let mut bytes = "\u{e9}".as_bytes().to_vec();
        bytes.push(0xff);
        assert!(contains_valid_multibyte_utf8(&bytes));
        let mut bytes = vec![0xff];
        bytes.extend_from_slice("\u{e9}".as_bytes());
        assert!(contains_valid_multibyte_utf8(&bytes));
    }

    #[test]
    fn utf16_without_bom_needs_length_quarter_nuls_and_one_parity() {
        let name = |bytes: &[u8]| detect_utf16_without_bom(bytes).map(|e| e.name());
        assert_eq!(name(b"a\0b\0"), Some("UTF-16LE"));
        assert_eq!(name(b"\0a\0b"), Some("UTF-16BE"));
        // Under four bytes is never UTF-16, whatever the NULs.
        assert_eq!(name(b"a\0b"), None);
        assert_eq!(name(b"\0a\0"), None);
        // Exactly a quarter NULs still counts.
        assert_eq!(name(b"a\0b\0cdef"), Some("UTF-16LE"));
        // Nine of ten NULs on one parity is UTF-16; eight of
        // ten is not, on either parity.
        let mut odd9 = b"a\0".repeat(9);
        odd9.extend_from_slice(b"\0a");
        assert_eq!(name(&odd9), Some("UTF-16LE"));
        let mut even9 = b"\0a".repeat(9);
        even9.extend_from_slice(b"a\0");
        assert_eq!(name(&even9), Some("UTF-16BE"));
        let mut odd8 = b"a\0".repeat(8);
        odd8.extend_from_slice(&b"\0a".repeat(2));
        assert_eq!(name(&odd8), None);
        let mut even8 = b"\0a".repeat(8);
        even8.extend_from_slice(&b"a\0".repeat(2));
        assert_eq!(name(&even8), None);
        // BOM-less UTF-16BE decodes whole through the legacy
        // entry point, like the LE form.
        let be: Vec<u8> = "hello\n"
            .encode_utf16()
            .flat_map(|unit| unit.to_be_bytes())
            .collect();
        assert_eq!(decode_legacy_text(&be), "hello\n");
    }

    #[test]
    fn text_decode_error_display_names_each_refusal() {
        assert_eq!(
            TextDecodeError::InvalidUtf8 { valid_up_to: 5 }.to_string(),
            "is not valid UTF-8 (first invalid byte at offset 5)"
        );
        assert_eq!(
            TextDecodeError::UndecodableLegacy.to_string(),
            "has bytes no known encoding decodes"
        );
        assert_eq!(
            TextDecodeError::UnsupportedUtf32.to_string(),
            "is UTF-32, which is not supported"
        );
    }

    #[test]
    fn legacy_text_does_not_misread_a_utf32_bom_as_utf16() {
        let mut bytes = b"\xFF\xFE\x00\x00".to_vec();
        bytes.extend_from_slice(&[0x68, 0, 0, 0, 0x69, 0, 0, 0]);
        let decoded = decode_legacy_text(&bytes);
        assert!(decoded.contains('\u{FFFD}'), "decoded: {decoded:?}");
    }
}
