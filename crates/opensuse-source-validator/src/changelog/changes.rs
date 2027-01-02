//! Parsing of `.changes` files: entries, headers, timestamps.
//!
//! The format is the one `changelog` writes: a 67-dash separator, a
//! `Day Mon DD HH:MM:SS UTC YYYY - Name <email>` header, a blank line,
//! then `-` / `*` bullets with indented continuations. The parser is
//! lenient about what it accepts — validation decides what is wrong —
//! but strict about what it reports: a header that does not parse is
//! `None`, never a guessed date. The civil-date conversion is the
//! `time` crate's calendar (`Date::from_calendar_date`); the shape
//! rules around it — token count, the `day_zero_padded` flag, the UTC
//! zone demand, the year range — are RPM policy, not calendar math.

use crate::text::{TextPreamble, decode_mixed, guessed_can_error, split_text_preamble};

/// The separator length `changelog` writes (67 dashes).
pub const SEPARATOR_LEN: usize = 67;

/// Release archive suffixes, longest first: the stem read strips
/// the longest match, so a `.tar.gz` keeps its `.tar` out of the
/// stem. The one list every archive read shares — the changelog
/// validator/generator, the NEWS tarball lookup, and the local-build
/// tarball gate / `check source-files` obscpio resolution — so a
/// suffix added to one read and not the others can no longer
/// silently diverge them.
///
/// `.zip` is deliberately not a tarball: `tar` cannot read it (so
/// the NEWS lookup must not treat it as one) and the buildtime tar
/// service cannot generate one from a committed `.obscpio` (so the
/// obscpio resolution must not treat it as one either). It counts
/// as an archive only in the changelog rename read, where
/// `is_archive_file` adds it.
#[doc(hidden)]
pub const ARCHIVE_SUFFIXES: [&str; 15] = [
    ".tar.lzma",
    ".tar.bz2",
    ".tar.zst",
    ".tar.gz",
    ".tar.xz",
    ".tar.lz",
    ".tar.z",
    ".tbz2",
    ".tzst",
    ".tgz",
    ".txz",
    ".tbz",
    ".tlz",
    ".taz",
    ".tar",
];

/// A parsed entry header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub weekday: String,
    pub month: u32,
    pub day: u32,
    /// True when the header line wrote the day zero-padded
    /// (`Jul 09`); the canonical form is space-padded (`Jul  9`,
    /// as `render` writes it).
    pub day_zero_padded: bool,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub year: i32,
    /// The author part after ` - `, verbatim (`Name <email>` or
    /// whatever the file carries).
    pub author: String,
    /// Seconds since the Unix epoch (UTC).
    pub timestamp: i64,
}

impl Header {
    /// The author is the full `Name <email>` form: a non-empty name
    /// and an `<email>` with an `@` inside. A bare email fails this.
    pub fn author_is_full_form(&self) -> bool {
        let Some((name, rest)) = self.author.split_once('<') else {
            return false;
        };
        if name.trim().is_empty() || !rest.ends_with('>') {
            return false;
        }
        let email = &rest[..rest.len() - 1];
        !email.is_empty() && email.contains('@') && !email.contains(char::is_whitespace)
    }

    /// Render the header line in canonical form (English names,
    /// space-padded day, exactly as `LC_ALL=C date -u` writes it).
    /// `None` when the month is out of range: a hand-built header
    /// with `month: 0` or `month: 13` fails here, never panics.
    pub fn render(&self) -> Option<String> {
        let month = month_name(self.month)?;
        Some(format!(
            "{} {} {:2} {:02}:{:02}:{:02} UTC {} - {}",
            self.weekday,
            month,
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.year,
            self.author
        ))
    }
}

const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The month name, `None` for an out-of-range month: a `Header`
/// built by hand with `month: 0` or `month: 13` must not panic its
/// renderer.
fn month_name(month: u32) -> Option<&'static str> {
    month
        .checked_sub(1)
        .and_then(|index| MONTHS.get(index as usize).copied())
}

fn month_number(name: &str) -> Option<u32> {
    MONTHS.iter().position(|m| *m == name).map(|i| i as u32 + 1)
}

/// The abbreviated English weekday name (`Mon`..`Sun`) for a
/// [`time::Weekday`]: the RPM header spelling, as [`Header::render`]
/// writes it. The table is the same one [`parse_header`] validates
/// the weekday token against.
pub fn weekday_abbr(weekday: time::Weekday) -> &'static str {
    WEEKDAYS[weekday.number_from_monday() as usize - 1]
}

/// Parse a header line. `None` when the line does not carry a
/// `Day Mon DD HH:MM:SS UTC YYYY - author` shape with a valid calendar
/// date — including when the ` - ` separator before the author is
/// missing (the source validator reads the date by accumulating tokens
/// until `-` or `@`, so a missing separator swallows the name into the
/// date and fails there too).
pub fn parse_header(line: &str) -> Option<Header> {
    let (date_part, author) = line.split_once(" - ")?;
    let author = author.trim().to_string();
    if author.is_empty() {
        return None;
    }
    let mut parts = date_part.split_whitespace();
    let weekday = parts.next()?;
    let month_name = parts.next()?;
    let day_token = parts.next()?;
    let day: u32 = day_token.parse().ok()?;
    let day_zero_padded = day_token.len() > 1 && day_token.starts_with('0');
    let time = parts.next()?;
    let zone = parts.next()?;
    let year: i32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || zone != "UTC" || !WEEKDAYS.contains(&weekday) {
        return None;
    }
    let month = month_number(month_name)?;
    let mut time_parts = time.split(':');
    let hour: u32 = time_parts.next()?.parse().ok()?;
    let minute: u32 = time_parts.next()?.parse().ok()?;
    let second: u32 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 || !(1000..=9999).contains(&year) {
        return None;
    }
    // The calendar check: the month must name one (`try_from` fails
    // for 0 and 13+) and the day must exist in it (Feb 29 only in a
    // leap year). The year range above is RPM policy — `time` alone
    // would accept -9999..=9999.
    let date = time::Date::from_calendar_date(
        year,
        time::Month::try_from(month as u8).ok()?,
        u8::try_from(day).ok()?,
    )
    .ok()?;
    let timestamp = date.midnight().assume_utc().unix_timestamp()
        + hour as i64 * 3600
        + minute as i64 * 60
        + second as i64;
    Some(Header {
        weekday: weekday.to_string(),
        month,
        day,
        day_zero_padded,
        hour,
        minute,
        second,
        year,
        author,
        timestamp,
    })
}

/// A line of twenty or more dashes (trailing whitespace allowed)
/// starts a new entry — the same threshold the reference scripts
/// split on (`^-{20,}$`): a bare `---` inside an entry body is
/// prose, not a separator, so it never splits the entry or opens
/// a phantom one after it.
pub fn is_separator(line: &str) -> bool {
    let trimmed = line.trim_end();
    trimmed.len() >= 20 && trimmed.chars().all(|c| c == '-')
}

/// One entry: its separator, its header, and its body lines.
#[derive(Debug, Clone)]
pub struct Entry {
    /// 1-based line number of the separator.
    pub separator_line: usize,
    /// 1-based line number of the header line.
    pub header_line: usize,
    /// The parsed header, or `None` when the header line does not
    /// parse (validation reports it; the entry still exists).
    pub header: Option<Header>,
    /// The header line verbatim.
    pub header_raw: String,
    /// Body lines with 1-based line numbers, blank lines included,
    /// from the line after the header to the line before the next
    /// separator (or EOF).
    pub body: Vec<(usize, String)>,
    /// 1-based line number of the last body line.
    pub end_line: usize,
}

/// A bullet marker (`-`, `*`, `+`) followed by whitespace, and
/// the content after the whitespace run: the run is any
/// whitespace, so `-\tTODO` heads the same bullet `- TODO`
/// does and is never a continuation of the bullet above it. A
/// marker glued to its word (`-foo`) is no bullet. The one
/// marker read every predicate shares — a predicate stripping
/// only `- ` loses the tab bullet the parser headed.
#[doc(hidden)]
pub fn bullet_marker(text: &str) -> Option<(char, &str)> {
    let trimmed = text.trim_start();
    let marker = trimmed.chars().next()?;
    if !matches!(marker, '-' | '*' | '+') {
        return None;
    }
    let rest = &trimmed[marker.len_utf8()..];
    rest.starts_with(char::is_whitespace)
        .then(|| (marker, rest.trim_start()))
}

fn starts_bullet(trimmed: &str, markers: &[char]) -> bool {
    bullet_marker(trimmed).is_some_and(|(marker, _)| markers.contains(&marker))
}

impl Entry {
    /// Non-blank body lines.
    pub fn body_nonblank(&self) -> Vec<(usize, &str)> {
        self.body
            .iter()
            .filter(|(_, line)| !line.trim().is_empty())
            .map(|(n, line)| (*n, line.as_str()))
            .collect()
    }

    /// Bullets joined over their continuation lines: (first line
    /// number, joined text, indent). A line starting with a `-`,
    /// `*` or `+` marker and whitespace after it (a tab heads the
    /// same bullet a space does) starts a bullet; an indented line
    /// continues the previous one; any other non-blank line starts
    /// a bullet of its own so validation can flag it.
    pub fn bullets(&self) -> Vec<(usize, String, usize)> {
        let mut bullets: Vec<(usize, String, usize)> = Vec::new();
        for (n, line) in self.body_nonblank() {
            let indent = line.len() - line.trim_start().len();
            let trimmed = line.trim_start();
            if starts_bullet(trimmed, &['-', '*', '+']) {
                bullets.push((n, trimmed.to_string(), indent));
            } else if indent > 0 || line.starts_with('\t') {
                match bullets.last_mut() {
                    Some(last) => {
                        last.1.push(' ');
                        last.1.push_str(line.trim());
                    }
                    // No bullet yet: a continuation on its own is a
                    // bullet of its own, as in the else arm below.
                    None => bullets.push((n, trimmed.to_string(), indent)),
                }
            } else {
                bullets.push((n, trimmed.to_string(), indent));
            }
        }
        bullets
    }

    /// Top-level `-` bullets with their sub-bullets joined, for the
    /// checks that read a claim with its ids (bug-references): (first line
    /// number, joined text).
    pub fn groups(&self) -> Vec<(usize, String)> {
        let mut groups: Vec<(usize, String)> = Vec::new();
        for (n, line) in self.body_nonblank() {
            let trimmed = line.trim_start();
            if starts_bullet(trimmed, &['-']) || groups.is_empty() {
                groups.push((n, trimmed.to_string()));
            } else {
                match groups.last_mut() {
                    Some(last) => {
                        last.1.push(' ');
                        last.1.push_str(line.trim());
                    }
                    // Unreachable: the empty case pushes above. Kept
                    // total so the group is never dropped silently.
                    None => groups.push((n, trimmed.to_string())),
                }
            }
        }
        groups
    }

    /// The entry's raw text (separator through the last body line),
    /// for the byte-compare of older entries against the target.
    pub fn raw(&self, lines: &[String]) -> String {
        let start = self.separator_line - 1;
        let end = self.end_line;
        lines[start..end].join("\n")
    }
}

/// A parsed `.changes` file.
#[derive(Debug, Clone, Default)]
pub struct ChangesFile {
    pub lines: Vec<String>,
    pub entries: Vec<Entry>,
    /// True when line 1 is a separator.
    pub starts_with_separator: bool,
}

/// Parse a `.changes` file. A file with no separators has no entries;
/// the whole content is then a preamble validation flags.
pub fn parse_changes(text: &str) -> ChangesFile {
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let entries = parse_entries(&lines);
    ChangesFile {
        starts_with_separator: entries.first().is_some_and(|e| e.separator_line == 1),
        lines,
        entries,
    }
}

// Validation retains the snapshot, so its line index can borrow the text.
#[derive(Default)]
pub(crate) struct ParsedChanges<'a> {
    pub(crate) lines: Vec<&'a str>,
    pub(crate) entries: Vec<Entry>,
}

pub(crate) fn parse_borrowed(text: &str) -> ParsedChanges<'_> {
    let lines: Vec<_> = text.lines().collect();
    let entries = parse_entries(&lines);
    ParsedChanges { lines, entries }
}

fn parse_entries(lines: &[impl AsRef<str>]) -> Vec<Entry> {
    let seps: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| is_separator(line.as_ref()))
        .map(|(i, _)| i)
        .collect();
    let mut entries = Vec::new();
    for (k, &sep) in seps.iter().enumerate() {
        let header_idx = sep + 1;
        let header_raw = lines
            .get(header_idx)
            .map(AsRef::as_ref)
            .unwrap_or_default()
            .to_owned();
        let header = parse_header(&header_raw);
        let body_start = header_idx + 1;
        let body_end = seps.get(k + 1).copied().unwrap_or(lines.len());
        // A separator on the last line or right before another one leaves no body.
        let body: Vec<(usize, String)> = lines
            .get(body_start..body_end)
            .unwrap_or_default()
            .iter()
            .enumerate()
            .map(|(off, line)| (body_start + off + 1, line.as_ref().to_owned()))
            .collect();
        let end_line = body_end;
        entries.push(Entry {
            separator_line: sep + 1,
            header_line: header_idx + 1,
            header,
            header_raw,
            body,
            end_line,
        });
    }
    entries
}

pub(crate) fn same_entry(
    local: &ParsedChanges<'_>,
    entry: &Entry,
    target: &ParsedChanges<'_>,
    other: &Entry,
    last: bool,
) -> bool {
    let a = &local.lines[entry.separator_line - 1..entry.end_line];
    let b = &target.lines[other.separator_line - 1..other.end_line];
    if a == b {
        return true;
    }
    let a = normalize_changes_content(a.join("\n").as_bytes());
    let b = normalize_changes_content(b.join("\n").as_bytes());
    // Only the final entry may differ by its optional closing blank line.
    if last {
        a.trim_end_matches('\n') == b.trim_end_matches('\n')
    } else {
        a == b
    }
}

/// The line spans of the `.changes` entries the new text adds over
/// the old text: the newest entries with no matching entry in the
/// old file. Old entries are matched from the end, by normalized
/// raw text, so a deleted or edited old entry never hides an added
/// one — only a suffix identical to the old file's counts as old.
/// A file absent from the old text (`None`) is all added. Each span
/// is `(separator_line, end_line)`, inclusive, covering the entry's
/// separator, header, and body.
#[doc(hidden)]
pub fn added_entry_spans(new_text: &str, old_text: Option<&str>) -> Vec<(usize, usize)> {
    let staged = parse_borrowed(new_text);
    let base = old_text.map(parse_borrowed).unwrap_or_default();
    added_parsed_spans(&staged, &base)
}

pub(crate) fn added_parsed_spans(
    staged: &ParsedChanges<'_>,
    base: &ParsedChanges<'_>,
) -> Vec<(usize, usize)> {
    let mut matched = 0;
    while matched < staged.entries.len() && matched < base.entries.len() {
        let staged_entry = &staged.entries[staged.entries.len() - 1 - matched];
        let base_entry = &base.entries[base.entries.len() - 1 - matched];
        if !same_entry(staged, staged_entry, base, base_entry, matched == 0) {
            break;
        }
        matched += 1;
    }
    let added = staged.entries.len() - matched;
    staged
        .entries
        .iter()
        .take(added)
        .map(|entry| (entry.separator_line, entry.end_line))
        .collect()
}

/// The separator line: exactly 67 dashes.
pub fn separator_line() -> String {
    "-".repeat(SEPARATOR_LEN)
}

/// Strip trailing ASCII whitespace (spaces, tabs, carriage
/// returns) from one line. Unicode whitespace (NBSP, U+3000) is
/// content, not trailing whitespace, and a lone `\r` inside a line
/// is kept — only a trailing `\r` (the CRLF half) goes.
pub(crate) fn trim_trailing_ascii_whitespace(line: &str) -> &str {
    line.trim_end_matches([' ', '\t', '\r'])
}

/// The result of normalizing `.changes` bytes: the normalized text,
/// plus whether any byte had to be substituted with U+FFFD. A
/// substitution means the input held bytes no known encoding
/// decodes, so the normalized text is lossy. `source_encoding`
/// names the encoding the bytes were decoded from, when one was
/// guessed or detected (`None` for valid UTF-8).
pub struct NormalizeReport {
    pub text: String,
    pub had_undecodable_bytes: bool,
    pub source_encoding: Option<&'static str>,
    /// Whether the source was decoded from a guessed single-byte
    /// encoding. Such a guess can never report a decode error, so
    /// a wrong guess silently rewrites the file instead of
    /// refusing — and no refusal can tell the wrong guess apart
    /// from a right one: a mostly-UTF-8 file with one corrupt byte
    /// guesses windows-1252, exactly like a legitimate mixed
    /// UTF-8 + Latin-1 file, so the `--write` path warns about the
    /// guess (naming it) instead of refusing.
    pub guessed_single_byte: bool,
}

/// Normalize `.changes` content for writing: transcode to UTF-8 and
/// strip trailing whitespace on every line, preserved entries
/// included. Decoding is per line, so a valid UTF-8 line is never
/// rewritten by the legacy-encoding guess. A trailing line that
/// trims to empty is dropped when the input has no trailing
/// newline, and the trailing-newline state of the input is kept.
/// A UTF-8 BOM is stripped, and a UTF-16 file (with or without a
/// BOM) is decoded whole first — it cannot be split on `\n` bytes,
/// which would cut its characters in half.
pub fn normalize_changes_content(bytes: &[u8]) -> String {
    normalize_changes_content_checked(bytes).text
}

/// The canonical ending of normalized `.changes` text: the
/// text with its ending preserved in the one form a prepend
/// writes — a single blank line closing the last entry stays,
/// excess blank lines collapse to it, a missing final newline
/// is added, and a blank-only text reads as empty. History
/// preservation compares against this form, so the ending a
/// `generate --write` prepend produces is never itself a
/// history rewrite, while dropping (or adding) the inherited
/// closing blank line is.
pub fn canonical_changes_ending(text: &str) -> String {
    let trimmed = text.trim_end_matches('\n');
    if trimmed.is_empty() {
        String::new()
    } else if text.ends_with("\n\n") {
        format!("{trimmed}\n\n")
    } else {
        format!("{trimmed}\n")
    }
}

/// [`normalize_changes_content`], also reporting undecodable bytes.
pub fn normalize_changes_content_checked(bytes: &[u8]) -> NormalizeReport {
    // The BOM/UTF-16 preamble is shared with the server-text decoder (see [`split_text_preamble`]).
    let (bytes, guessed) = match split_text_preamble(bytes) {
        TextPreamble::Utf32(bytes) => {
            return NormalizeReport {
                text: String::from_utf8_lossy(bytes).into_owned(),
                had_undecodable_bytes: true,
                source_encoding: None,
                guessed_single_byte: false,
            };
        }
        TextPreamble::Utf16(encoding, input) => {
            let (decoded, _, had_errors) = encoding.decode(input);
            let mut report = normalize_changes_content_checked(decoded.as_bytes());
            report.had_undecodable_bytes |= had_errors;
            report.source_encoding = Some(encoding.name());
            // UTF-16 was detected, not guessed as a single-byte
            // encoding; the recursive report already says so.
            report.guessed_single_byte = false;
            return report;
        }
        TextPreamble::Plain(bytes, guessed) => (bytes, guessed),
    };
    let trailing_newline = bytes.ends_with(b"\n");
    let mut had_undecodable_bytes = false;
    let mut out = String::with_capacity(bytes.len());
    for (i, segment) in bytes.split(|&byte| byte == b'\n').enumerate() {
        if i != 0 {
            out.push('\n');
        }
        let text = match guessed {
            Some(encoding) => {
                let (decoded, had_errors) = decode_mixed(segment, encoding);
                had_undecodable_bytes |= had_errors;
                std::borrow::Cow::Owned(decoded)
            }
            None => String::from_utf8_lossy(segment),
        };
        out.push_str(trim_trailing_ascii_whitespace(&text));
    }
    if !trailing_newline {
        out.truncate(out.trim_end_matches('\n').len());
    }
    NormalizeReport {
        text: out,
        had_undecodable_bytes,
        source_encoding: guessed.map(|encoding| encoding.name()),
        guessed_single_byte: guessed.is_some_and(|encoding| !guessed_can_error(encoding)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::decode_with;

    #[test]
    fn parse_header_accepts_the_canonical_form() {
        let header =
            parse_header("Wed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>")
                .expect("canonical header parses");
        assert_eq!(header.weekday, "Wed");
        assert_eq!((header.year, header.month, header.day), (2026, 5, 27));
        assert_eq!(header.timestamp, 1779899508);
        assert_eq!((header.hour, header.minute, header.second), (16, 31, 48));
        assert_eq!(header.author, "Jane Packager <jane@example.com>");
        assert!(header.author_is_full_form());
        assert_eq!(
            header.render().as_deref(),
            Some("Wed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>")
        );
    }

    #[test]
    fn archive_suffixes_cover_every_tarball_spelling_but_not_zip() {
        // The NEWS-missed suffixes and the gate-only short
        // spellings are all in the one list now; `.zip` is an
        // archive, not a tarball, and stays out of it.
        for suffix in [
            ".txz",
            ".tbz2",
            ".tar.lz",
            ".tar.lzma",
            ".tar.z",
            ".tbz",
            ".tlz",
            ".taz",
            ".tzst",
        ] {
            assert!(
                ARCHIVE_SUFFIXES.contains(&suffix),
                "shared list misses {suffix}"
            );
        }
        assert!(!ARCHIVE_SUFFIXES.contains(&".zip"));
        // Longest first, with the plain `.tar` last: the stem read
        // strips the longest match, so `.tar` must never win over
        // a `.tar.*` suffix.
        assert_eq!(ARCHIVE_SUFFIXES.last(), Some(&".tar"));
        for pair in ARCHIVE_SUFFIXES.windows(2) {
            assert!(pair[0].len() >= pair[1].len());
        }
    }

    #[test]
    fn render_returns_none_for_an_out_of_range_month() {
        let header =
            parse_header("Wed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>")
                .expect("canonical header parses");
        let mut bad = header.clone();
        bad.month = 0;
        assert_eq!(bad.render(), None);
        bad.month = 13;
        assert_eq!(bad.render(), None);
    }

    #[test]
    fn parse_header_rejects_a_missing_author_separator() {
        // The validator swallows the name into the date here.
        assert!(parse_header("Sat Apr 14 2007 Tobias Blomberg <t@example.com>").is_none());
    }

    #[test]
    fn parse_header_rejects_impossible_dates_and_zones() {
        assert!(parse_header("Mon Feb 30 10:00:00 UTC 2026 - A <a@b.c>").is_none());
        assert!(parse_header("Mon Feb 29 10:00:00 UTC 2026 - A <a@b.c>").is_none());
        assert!(parse_header("Sat Feb 29 10:00:00 UTC 2020 - A <a@b.c>").is_some());
        assert!(parse_header("Wed May 27 16:31:48 CEST 2026 - A <a@b.c>").is_none());
        assert!(parse_header("Wed May 27 16:31:48 UTC 2026 - A <a@b.c>").is_some());
    }

    #[test]
    fn parse_header_keeps_a_bare_email_for_the_author_form_check() {
        let header =
            parse_header("Wed May 27 16:31:48 UTC 2026 - jane@example.com").expect("date parses");
        assert!(!header.author_is_full_form());
    }

    #[test]
    fn weekday_abbr_spells_all_seven_days() {
        use time::Weekday::*;
        for (weekday, name) in [
            (Monday, "Mon"),
            (Tuesday, "Tue"),
            (Wednesday, "Wed"),
            (Thursday, "Thu"),
            (Friday, "Fri"),
            (Saturday, "Sat"),
            (Sunday, "Sun"),
        ] {
            assert_eq!(weekday_abbr(weekday), name);
        }
    }

    #[test]
    fn added_spans_match_a_crlf_suffix_with_adjacent_separators() {
        let sep = "-".repeat(67);
        let old = format!("{sep}\n{sep}\nheader\n\n- café\n{sep}\n");
        let staged = format!("{sep}\nnew\n\n- added\n{old}").replace('\n', "\r\n");
        assert_eq!(added_entry_spans(&staged, Some(&old)), vec![(1, 4)]);
    }

    #[test]
    fn parse_changes_splits_entries() {
        let text = [
            "-------------------------------------------------------------------",
            "Wed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>",
            "",
            "- Update to 2.0",
            "",
            "-------------------------------------------------------------------",
            "Tue May 26 10:00:00 UTC 2026 - Jane <jane@example.com>",
            "",
            "- Initial package",
            "",
        ]
        .join("\n");
        let file = parse_changes(&text);
        assert!(file.starts_with_separator);
        assert_eq!(file.entries.len(), 2);
        assert_eq!(file.entries[0].separator_line, 1);
        assert_eq!(file.entries[0].header_line, 2);
        assert!(file.entries[0].header.is_some());
        assert_eq!(file.entries[1].separator_line, 6);
        assert_eq!(file.entries[0].bullets().len(), 1);
        assert_eq!(file.entries[0].groups().len(), 1);
    }

    #[test]
    fn parse_changes_survives_a_trailing_or_doubled_separator() {
        let sep = separator_line();
        let file = parse_changes(&format!("{sep}\n"));
        assert_eq!(file.entries.len(), 1);
        assert!(file.entries[0].header.is_none());
        assert!(file.entries[0].body.is_empty());
        assert_eq!(file.entries[0].raw(&file.lines), sep);

        let text = format!(
            "{sep}\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Fix\n"
        );
        let file = parse_changes(&text);
        assert_eq!(file.entries.len(), 2);
        assert!(file.entries[0].body.is_empty());
        assert_eq!(file.entries[0].raw(&file.lines), sep);
        assert!(file.entries[1].header.is_some());
    }

    #[test]
    fn parse_changes_without_a_separator_has_no_entries() {
        let file = parse_changes("- Update to 2.0\n");
        assert!(!file.starts_with_separator);
        assert!(file.entries.is_empty());
    }

    #[test]
    fn parse_changes_ignores_a_short_dash_line_inside_an_entry() {
        // A bare `---` in the body is prose, not a separator: the
        // entry stays whole instead of splitting at the phantom
        // header the short line would open.
        let sep = separator_line();
        let text = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Update to 2.0\n---\n- Still the same entry\n"
        );
        let file = parse_changes(&text);
        assert_eq!(file.entries.len(), 1);
        assert!(file.entries[0].body.iter().any(|(_, line)| line == "---"));
    }

    #[test]
    fn parse_changes_splits_on_twenty_dashes_but_not_nineteen() {
        let twenty = "-".repeat(20);
        let nineteen = "-".repeat(19);
        let header = "Wed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>";
        let text = format!(
            "{twenty}\n{header}\n\n- First\n{nineteen}\n- Still first\n{twenty}\n{header}\n\n- Second\n"
        );
        let file = parse_changes(&text);
        assert_eq!(file.entries.len(), 2);
        assert_eq!(file.entries[0].separator_line, 1);
        assert_eq!(file.entries[1].separator_line, 7);
    }

    #[test]
    fn normalize_trims_trailing_whitespace_on_preserved_lines() {
        let bytes = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Update to 2.0   \n  continuation with a tab\t\n";
        let out = normalize_changes_content(bytes);
        assert_eq!(
            out,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Update to 2.0\n  continuation with a tab\n"
        );
    }

    #[test]
    fn normalize_keeps_valid_utf8_verbatim() {
        let text = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Tomáš Chvátal <tomas.chvatal@gmail.com>\n\n- Update to 2.0\n";
        assert_eq!(normalize_changes_content(text.as_bytes()), text);
    }

    #[test]
    fn normalize_transcodes_a_latin1_author_name() {
        let mut bytes = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Tom".to_vec();
        bytes.extend_from_slice(b"\xe1s Chv\xe1tal <tomas.chvatal@gmail.com>\n\n- Update to 2.0\n");
        let out = normalize_changes_content(&bytes);
        assert_eq!(
            out,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Tomás Chvátal <tomas.chvatal@gmail.com>\n\n- Update to 2.0\n"
        );
    }

    #[test]
    fn normalize_preserves_the_trailing_newline_state() {
        assert_eq!(
            normalize_changes_content(b"- Update to 2.0"),
            "- Update to 2.0"
        );
        assert_eq!(
            normalize_changes_content(b"- Update to 2.0\n"),
            "- Update to 2.0\n"
        );
        assert_eq!(normalize_changes_content(b""), "");
        // A trailing line that trims to empty is dropped; the newline state is kept.
        assert_eq!(normalize_changes_content(b"a\n   "), "a");
        assert_eq!(normalize_changes_content(b"a\n\n   "), "a");
        assert_eq!(normalize_changes_content(b"a\n \t\n  \n"), "a\n\n\n");
        assert_eq!(normalize_changes_content(b"\n \t\nb  "), "\n\nb");
        // CRLF line endings normalize to LF.
        assert_eq!(normalize_changes_content(b"a\r\nb\r\n"), "a\nb\n");
        assert_eq!(normalize_changes_content(b"a\r\nb"), "a\nb");
    }

    #[test]
    fn decode_with_replaces_undecodable_bytes() {
        // A lone Shift_JIS lead byte decodes with errors to U+FFFD.
        let (out, had_errors) = decode_with(b"\x82", encoding_rs::SHIFT_JIS);
        assert_eq!(out, "\u{FFFD}");
        assert!(had_errors);
    }

    #[test]
    fn decode_mixed_reports_an_undecodable_run() {
        // A lone undecodable run sets the flag.
        let mut bytes = "Th\u{e9} ".as_bytes().to_vec();
        bytes.extend_from_slice(b"\x82");
        let (text, had_errors) = decode_mixed(&bytes, encoding_rs::SHIFT_JIS);
        assert!(had_errors);
        assert!(text.contains('\u{FFFD}'));
    }

    #[test]
    fn normalize_transcodes_and_trims_preserved_entries() {
        // Trailing spaces and a Latin-1 author come out clean.
        let mut bytes = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Update to 2.0\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Tom".to_vec();
        bytes.extend_from_slice(
            b"\xe1s Chv\xe1tal <tomas.chvatal@gmail.com>  \n\n- Initial package   \n",
        );
        let out = normalize_changes_content(&bytes);
        assert_eq!(
            out,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Update to 2.0\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Tomás Chvátal <tomas.chvatal@gmail.com>\n\n- Initial package\n"
        );
    }

    #[test]
    fn normalize_mixed_utf8_and_latin1_preserves_the_utf8_half() {
        // The newer UTF-8 half stays byte-identical; the older Latin-1 byte transcodes.
        let mut input = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Tomás Chvátal <tomas.chvatal@gmail.com>\n\n- Update to 2.0\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Andr".as_bytes().to_vec();
        input.extend_from_slice(b"\xe9 Martin <andre@example.com>\n\n- Fix the th\xe9\n");
        let normalized = normalize_changes_content(&input);
        assert_eq!(
            normalized,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Tomás Chvátal <tomas.chvatal@gmail.com>\n\n- Update to 2.0\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - André Martin <andre@example.com>\n\n- Fix the thé\n"
        );
    }

    #[test]
    fn normalize_mixed_line_keeps_the_valid_utf8_span() {
        // The valid span survives; the bad byte transcodes.
        let mut input = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Th".to_vec();
        input.extend_from_slice("é and Th".as_bytes());
        input.extend_from_slice(b"\xe9\n");
        let normalized = normalize_changes_content(&input);
        assert_eq!(
            normalized,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Thé and Thé\n"
        );
    }

    #[test]
    fn normalize_transcodes_a_windows1250_czech_entry() {
        // 0xF8/0xB9 differ between windows-1250 and windows-1252: this pins the guessed encoding.
        let input = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jan Novak <jan@example.com>\n\n- Oprava zpracov\xe1n\xed z\xe1znam\xf9 a p\xf8ehled\xf9\n- Zm\xecna nastaven\xed pro v\xb9echny u\xbeivatele\n";
        let normalized = normalize_changes_content(input);
        assert_eq!(
            normalized,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jan Novak <jan@example.com>\n\n- Oprava zpracování záznamů a přehledů\n- Změna nastavení pro všechny uživatele\n"
        );
    }

    #[test]
    fn normalize_transcodes_a_shift_jis_entry() {
        // The whole line transcodes, not byte by byte: Shift_JIS characters span two bytes.
        let mut input = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - ".to_vec();
        input.extend_from_slice(b"\x8eR\x93c\x91\xbe\x98Y <yamada@example.com>\n\n- \x83e\x83X\x83g\x82\xcc\x8fC\x90\xb3\n");
        let normalized = normalize_changes_content(&input);
        assert_eq!(
            normalized,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - 山田太郎 <yamada@example.com>\n\n- テストの修正\n"
        );
    }

    #[test]
    fn normalize_mixed_shift_jis_and_utf8_preserves_the_utf8_line() {
        // The UTF-8 line stays verbatim though its bytes decode as half-width katakana in Shift_JIS.
        let mut input = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - ".to_vec();
        input.extend_from_slice(b"\x8eR\x93c\x91\xbe\x98Y <yamada@example.com>\n\n- \x83e\x83X\x83g\x82\xcc\x8fC\x90\xb3\n- Update the th\xc3\xa9\n");
        let normalized = normalize_changes_content(&input);
        assert_eq!(
            normalized,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - 山田太郎 <yamada@example.com>\n\n- テストの修正\n- Update the thé\n"
        );
    }

    #[test]
    fn normalize_replaces_a_lone_undecodable_byte() {
        // The lone byte reads as windows-1252 ‚.
        let normalized = normalize_changes_content(b"\x82");
        assert_eq!(normalized, "‚");
    }

    #[test]
    fn normalize_strips_a_utf8_bom_on_both_paths() {
        // The BOM is stripped on both paths.
        assert_eq!(
            normalize_changes_content(b"\xEF\xBB\xBF- Update to 2.0\n"),
            "- Update to 2.0\n"
        );
        let mut bytes = b"\xEF\xBB\xBF- Update to 2.0\n- Fix the th".to_vec();
        bytes.extend_from_slice(b"\xe9\n");
        assert_eq!(
            normalize_changes_content(&bytes),
            "- Update to 2.0\n- Fix the th\u{e9}\n"
        );
    }

    #[test]
    fn normalize_decodes_utf16_with_a_bom() {
        // Decoded whole, not cut mid-character on `\n` bytes.
        let text = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Update to 2.0\n";
        let mut le = vec![0xFF, 0xFE];
        le.extend(text.encode_utf16().flat_map(|unit| unit.to_le_bytes()));
        assert_eq!(normalize_changes_content(&le), text);
        let mut be = vec![0xFE, 0xFF];
        be.extend(text.encode_utf16().flat_map(|unit| unit.to_be_bytes()));
        assert_eq!(normalize_changes_content(&be), text);
    }

    #[test]
    fn normalize_decodes_utf16_without_a_bom() {
        // No BOM: the detector recognizes UTF-16LE from the NUL pattern.
        let text = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0 with several words of body text here\n- And a second bullet line to give the detector more to read\n";
        let bytes: Vec<u8> = text
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        assert_eq!(normalize_changes_content(&bytes), text);
    }

    #[test]
    fn normalize_checked_reports_undecodable_bytes() {
        // A truncated UTF-16 file flags undecodable bytes and carries U+FFFD.
        let mut le = vec![0xFF, 0xFE];
        le.extend("ab\n".encode_utf16().flat_map(|unit| unit.to_le_bytes()));
        le.push(0x61);
        let report = normalize_changes_content_checked(&le);
        assert!(report.had_undecodable_bytes);
        assert!(report.text.contains('\u{FFFD}'));
        let mut be = vec![0xFE, 0xFF];
        be.extend("ab\n".encode_utf16().flat_map(|unit| unit.to_be_bytes()));
        be.push(0x61);
        assert!(normalize_changes_content_checked(&be).had_undecodable_bytes);
        // Clean input reports nothing, even with a genuine U+FFFD already in the text.
        let clean = normalize_changes_content_checked("a \u{FFFD} b\n".as_bytes());
        assert!(!clean.had_undecodable_bytes);
        // A lone byte disables the multi-byte probers, so the per-line flag cannot fire on single-byte guesses — the write path warns about the guess instead.
    }

    #[test]
    fn normalize_checked_reports_utf32_bom_as_undecodable() {
        // A UTF-32 BOM is not UTF-16: misreading it would silently mangle the file.
        let mut le = vec![0xFF, 0xFE, 0x00, 0x00];
        for ch in "ab\n".chars() {
            le.extend((ch as u32).to_le_bytes());
        }
        assert!(normalize_changes_content_checked(&le).had_undecodable_bytes);
        let mut be = vec![0x00, 0x00, 0xFE, 0xFF];
        for ch in "ab\n".chars() {
            be.extend((ch as u32).to_be_bytes());
        }
        assert!(normalize_changes_content_checked(&be).had_undecodable_bytes);
    }

    #[test]
    fn normalize_mixed_utf8_with_a_lone_corrupt_byte_still_transcodes() {
        // The corrupt byte hides in the same windows-1252 guess, so no refusal can tell it apart — the file still transcodes.
        let mut input = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Tom\u{e1}s Chv\u{e1}tal <tomas.chvatal@gmail.com>\n\n- Update to 2.0\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Andr".as_bytes().to_vec();
        input.extend_from_slice(b"\xe9 Martin <andre@example.com>\n\n- Fix the th\xe9\n");
        input.extend_from_slice(b"\x82\n");
        let report = normalize_changes_content_checked(&input);
        assert!(!report.had_undecodable_bytes);
        assert_eq!(report.source_encoding, Some("windows-1252"));
        assert!(report.guessed_single_byte);
    }

    #[test]
    fn normalize_shift_jis_with_a_trailing_corrupt_byte_still_transcodes() {
        // The lone byte disables the multi-byte probers, so the Japanese body rewrites as mojibake — and the only refusal rule would also catch legitimate mixed files.
        let mut input = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - ".to_vec();
        input.extend_from_slice(b"\x8eR\x93c\x91\xbe\x98Y <yamada@example.com>\n\n- \x83e\x83X\x83g\x82\xcc\x8fC\x90\xb3\n");
        input.push(0x82);
        let report = normalize_changes_content_checked(&input);
        assert!(!report.had_undecodable_bytes);
        assert_eq!(report.source_encoding, Some("windows-1252"));
        assert!(report.guessed_single_byte);
    }

    #[test]
    fn normalize_still_transcodes_a_pure_latin1_file() {
        // A pure Latin-1 file still transcodes on the guess, with the flag set for the write-path warning.
        let mut bytes = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Andr".to_vec();
        bytes.extend_from_slice(b"\xe9 Martin <andre@example.com>\n\n- Fix the th\xe9\n");
        let report = normalize_changes_content_checked(&bytes);
        assert!(!report.had_undecodable_bytes);
        assert!(report.guessed_single_byte);
        assert!(report.text.contains("Fix the th\u{e9}"));
    }

    #[test]
    fn normalize_keeps_unicode_whitespace_and_lone_carriage_returns() {
        // NBSP/U+3000 are content, a lone `\r` is not a line ending:
        // neither is stripped.
        assert_eq!(
            normalize_changes_content("a\u{00A0}\n".as_bytes()),
            "a\u{00A0}\n"
        );
        assert_eq!(
            normalize_changes_content("a\u{3000}\n".as_bytes()),
            "a\u{3000}\n"
        );
        assert_eq!(normalize_changes_content(b"a\rb\n"), "a\rb\n");
        // A trailing `\r` is the CRLF half and still goes.
        assert_eq!(normalize_changes_content(b"a\r\n"), "a\n");
        assert_eq!(normalize_changes_content(b"a \r\n"), "a\n");
    }

    #[test]
    fn normalize_transcodes_an_euc_jp_entry() {
        // A second multi-byte legacy encoding, pinned with a body long enough to place.
        let (body, _, had_errors) =
            encoding_rs::EUC_JP.encode("\u{30c6}\u{30b9}\u{30c8}\u{306e}\u{4fee}\u{6b63}\u{3068}\u{66f4}\u{65b0}\u{306e}\u{78ba}\u{8a8d}");
        assert!(!had_errors);
        let mut input = b"-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Yamada <yamada@example.com>\n\n- ".to_vec();
        input.extend_from_slice(&body);
        input.push(b'\n');
        let normalized = normalize_changes_content(&input);
        assert_eq!(
            normalized,
            "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Yamada <yamada@example.com>\n\n- \u{30c6}\u{30b9}\u{30c8}\u{306e}\u{4fee}\u{6b63}\u{3068}\u{66f4}\u{65b0}\u{306e}\u{78ba}\u{8a8d}\n"
        );
    }
}
