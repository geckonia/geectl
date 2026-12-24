//! Mixed-encoding text: the decoding core lives in
//! `opensuse-source-validator` (the validator crate); this module
//! keeps the geectl-only package/log decode policies and re-exports
//! the shared helpers so internal callers are unchanged.

#[cfg(test)]
pub(crate) use opensuse_source_validator::text::decode_with;
pub(crate) use opensuse_source_validator::text::{
    TextDecodeError, TextPreamble, canonical_ref_id, canonicalize_ref_tokens, decode_legacy_text,
    decode_legacy_text_checked, decode_mixed, guessed_can_error, has_suffix_ci,
    mentions_standalone_id, split_text_preamble,
};

/// The geectl error kind for a text-decode refusal: the crate
/// kind mapped back, so callers distinguish undecodable content
/// from an unsupported encoding by kind, never by message text.
pub(crate) fn decode_error_kind(error: TextDecodeError) -> crate::error::ErrorKind {
    match error.error_kind() {
        opensuse_source_validator::error::ErrorKind::UnsupportedContentEncoding => {
            crate::error::ErrorKind::UnsupportedContentEncoding
        }
        _ => crate::error::ErrorKind::UndecodableContent,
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

#[cfg(test)]
mod tests {
    use super::*;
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
}
