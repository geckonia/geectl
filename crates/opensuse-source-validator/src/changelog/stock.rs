//! The stock `changelog2spec` `.changes` heading grammar, as a
//! typed fail-closed model for converters.
//!
//! This is deliberately not the validation parser in
//! [`super::changes`]: that one judges the canonical form
//! `changelog` writes (exact-case `Day Mon DD HH:MM:SS UTC YYYY -
//! author`, whole-line dash separator) and reports deviations as
//! findings. A converter instead has to accept every heading
//! stock accepts — optional time, named and numeric zones,
//! case-insensitive weekday and month, an optional `* ` prefix,
//! an author without the dash — and refuse the rest, because
//! silently re-reading a malformed heading as body text drops an
//! entry. The two grammars stay separate so neither bound leaks
//! into the other: widening validation to stock acceptance would
//! stop flagging non-canonical files, and narrowing a converter
//! to the canonical form would reject stock-accepted entries.
//!
//! Rendering, entry-order and empty-body policy, and the Debian
//! conversion stay with the consumer; this module models only
//! the heading and separator literals and the instant they name.

use std::fmt;

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// One stock `.changes` entry heading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockHeading {
    pub year: i32,
    /// Month number, 1-12.
    pub month: u8,
    pub day: u8,
    /// Heading instant: the written time in its zone, or noon
    /// UTC when the heading carries no time (stock's rule).
    pub epoch: i64,
    /// Render-zone offset in seconds: stock takes it only from
    /// a named zone, never from a numeric offset.
    pub render_offset: Option<i64>,
    /// The author text verbatim, with any `- ` separator before
    /// it stripped; guaranteed to carry a mail address.
    pub author: String,
}

/// Why a heading-shaped line is outside the stock grammar. The
/// `Display` text names the offending field so a converter can
/// refuse with it verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StockHeadingError {
    /// Fields run out after the month.
    Incomplete,
    /// The token after the weekday is not a month name.
    BadMonth(String),
    /// The day token is not a day number.
    BadDay(String),
    /// The time token is not `HH:MM:SS`.
    BadTime(String),
    /// A time with no zone after it.
    MissingZone,
    /// A zone with no modelled offset.
    UnknownZone(String),
    /// The year token is not a year.
    BadYear(String),
    /// A year outside 1900-9999.
    YearOutOfRange(i32),
    /// The author carries no mail address (or control text).
    AuthorWithoutMail(String),
    /// The named date does not exist.
    NonexistentDate { year: i32, month: u8, day: u8 },
}

impl fmt::Display for StockHeadingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => write!(
                f,
                "incomplete .changes heading: fields run out after \
                 the month; refusing"
            ),
            Self::BadMonth(month) => write!(
                f,
                ".changes heading month {month:?} is not a month name; refusing"
            ),
            Self::BadDay(day) => write!(
                f,
                ".changes heading day {day:?} is not a day number; refusing"
            ),
            Self::BadTime(time) => write!(
                f,
                ".changes heading time {time:?} is not HH:MM:SS; refusing"
            ),
            Self::MissingZone => {
                write!(f, ".changes heading time carries no time zone; refusing")
            }
            Self::UnknownZone(zone) => write!(
                f,
                ".changes heading time zone {zone:?} has no modelled offset; refusing"
            ),
            Self::BadYear(year) => {
                write!(f, ".changes heading year {year:?} is not a year; refusing")
            }
            Self::YearOutOfRange(year) => write!(
                f,
                ".changes heading year {year} is outside 1900-9999; refusing"
            ),
            Self::AuthorWithoutMail(author) => write!(
                f,
                ".changes heading author {author:?} carries no mail address; refusing"
            ),
            Self::NonexistentDate { year, month, day } => write!(
                f,
                ".changes heading date {year}-{month:02}-{day:02} does not exist; refusing"
            ),
        }
    }
}

impl std::error::Error for StockHeadingError {}

/// A stock separator rule: a column-zero line starting with at
/// least fourteen dashes or at least twenty-four equals signs.
/// Stock reads the rule as a prefix, so trailing text after the
/// run still separates; an indented rule is body text. This is
/// wider than the validation separator in [`super::changes`]
/// (a whole line of twenty or more dashes) on purpose — see the
/// module docs.
pub fn is_stock_rule(line: &str) -> bool {
    line.starts_with("--------------") || line.starts_with("========================")
}

/// Parse one entry heading line. `None` means the line is body
/// content: it does not start at column zero with a weekday
/// name (an indented weekday line is a body continuation, and a
/// leading `* ` before the weekday is the one prefix stock
/// allows). `Some(Err(..))` means the line has the heading shape
/// — weekday first — but a field outside the accepted grammar,
/// which a converter must refuse naming the field instead of
/// falling through to body text and dropping the entry.
pub fn parse_stock_heading(line: &str) -> Option<Result<StockHeading, StockHeadingError>> {
    if line.starts_with(char::is_whitespace) {
        return None;
    }
    let line = line.strip_prefix("* ").unwrap_or(line);
    // Tokens are scanned with their byte offsets so the author
    // can be sliced from the original line verbatim instead of
    // re-joined from tokens.
    let mut pos = 0usize;
    fn next_token<'a>(line: &'a str, pos: &mut usize) -> Option<&'a str> {
        let rest = &line[*pos..];
        let skipped = rest.len() - rest.trim_start().len();
        let rest = &rest[skipped..];
        if rest.is_empty() {
            *pos = line.len();
            return None;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        *pos += skipped + end;
        Some(&rest[..end])
    }
    let weekday = next_token(line, &mut pos)?;
    if !WEEKDAYS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(weekday))
    {
        return None;
    }
    let month_name = next_token(line, &mut pos)?;
    let Some(month_index) = MONTHS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(month_name))
    else {
        return Some(Err(StockHeadingError::BadMonth(month_name.to_owned())));
    };
    let month = u8::try_from(month_index + 1).expect("month index fits");

    // Weekday + month is the heading shape: running out of
    // fields after it is an incomplete heading, not body text.
    macro_rules! heading_field {
        () => {
            match next_token(line, &mut pos) {
                Some(field) => field,
                None => return Some(Err(StockHeadingError::Incomplete)),
            }
        };
    }
    let day_token = heading_field!();
    let Some(day) = parse_unsigned::<u8>(day_token) else {
        return Some(Err(StockHeadingError::BadDay(day_token.to_owned())));
    };
    // Optional `HH:MM:SS TZ` between the day and the year. The
    // zone must have a modelled offset: ordering and any
    // rendered date follow the epoch, so an unknown zone is
    // refused naming it rather than read as UTC. A year
    // immediately after the time is a missing zone, not an
    // unknown zone named by the year.
    let mut next = heading_field!();
    let mut time_of_day: Option<i64> = None;
    let mut zone_offset: Option<i64> = None;
    let mut render_offset: Option<i64> = None;
    if next.contains(':') {
        let Some(seconds) = parse_time(next) else {
            return Some(Err(StockHeadingError::BadTime(next.to_owned())));
        };
        time_of_day = Some(seconds);
        let Some(zone) = next_token(line, &mut pos) else {
            return Some(Err(StockHeadingError::MissingZone));
        };
        // Only an unsigned digit token reads as the year: a
        // signed numeric token is a malformed zone and refuses
        // as unknown below, naming it.
        if parse_unsigned::<i32>(zone).is_some_and(|year| (1900..=9999).contains(&year)) {
            return Some(Err(StockHeadingError::MissingZone));
        }
        let Some((offset, render)) = stock_zone_offset_seconds(zone) else {
            return Some(Err(StockHeadingError::UnknownZone(zone.to_owned())));
        };
        zone_offset = Some(offset);
        render_offset = render;
        next = heading_field!();
    }
    let Some(year) = parse_unsigned::<i32>(next) else {
        return Some(Err(StockHeadingError::BadYear(next.to_owned())));
    };
    if !(1900..=9999).contains(&year) {
        return Some(Err(StockHeadingError::YearOutOfRange(year)));
    }
    // The author is the original text after the year, verbatim:
    // repeated spaces and tabs inside it survive. Only the
    // whitespace before it and an optional `- ` separator are
    // stripped; a lone `-` with nothing after it stays the
    // author text the refusal names.
    let rest = line[pos..].trim_start();
    let author = match rest.strip_prefix('-') {
        Some(after_dash)
            if after_dash.starts_with(char::is_whitespace)
                && !after_dash.trim_start().is_empty() =>
        {
            after_dash.trim_start()
        }
        _ => rest,
    }
    .trim_end()
    .to_owned();
    if !author.contains('@') || author.chars().any(|c| c.is_control() && c != '\t') {
        return Some(Err(StockHeadingError::AuthorWithoutMail(author)));
    }
    // The date must exist; the written weekday is not trusted.
    let month_enum = time::Month::try_from(month).expect("month in range");
    let Ok(date) = time::Date::from_calendar_date(year, month_enum, day) else {
        return Some(Err(StockHeadingError::NonexistentDate { year, month, day }));
    };
    let epoch = date.midnight().assume_utc().unix_timestamp() + time_of_day.unwrap_or(12 * 3600)
        - zone_offset.unwrap_or(0);
    Some(Ok(StockHeading {
        year,
        month,
        day,
        epoch,
        render_offset,
        author,
    }))
}

/// An unsigned decimal field. Rust's integer parse accepts a
/// leading `+`, which is not a stock spelling for any heading
/// field, so a signed token refuses instead of reading as the
/// number.
fn parse_unsigned<T>(token: &str) -> Option<T>
where
    T: std::str::FromStr,
{
    (!token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| token.parse().ok())
        .flatten()
}

/// `HH:MM:SS` as seconds of day; a leap second folds to the
/// minute's end, as stock's date parser reads it. Each field is
/// exactly two digits.
fn parse_time(token: &str) -> Option<i64> {
    let mut parts = token.split(':');
    let (Some(hour), Some(minute), Some(second), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let field = |value: &str, max: u8| -> Option<i64> {
        (value.len() == 2)
            .then(|| parse_unsigned::<u8>(value))
            .flatten()
            .filter(|number| *number <= max)
            .map(i64::from)
    };
    Some(field(hour, 23)? * 3600 + field(minute, 59)? * 60 + field(second, 60)?.min(59))
}

/// Epoch and render offsets in seconds for a heading zone,
/// following stock `changelog2spec`: a numeric `+HHMM` offset
/// sets the epoch only (stock's render zone comes from a named
/// zone), and a named zone carries the offset stock's
/// `Time::Zone` table gives it — IST is +05:30 there, and
/// abbreviations with no stock offset (WEST, SAST, TRT, ACST,
/// ACDT, AWST, Z) are unmodelled and return `None` so the
/// caller refuses naming the zone instead of carrying an
/// invented offset. Named zones are case-insensitive.
pub fn stock_zone_offset_seconds(zone: &str) -> Option<(i64, Option<i64>)> {
    if zone.len() == 5
        && matches!(zone.as_bytes()[0], b'+' | b'-')
        && zone[1..].chars().all(|c| c.is_ascii_digit())
    {
        let hours: i64 = zone[1..3].parse().ok()?;
        let minutes: i64 = zone[3..5].parse().ok()?;
        if hours > 14 || minutes > 59 {
            return None;
        }
        let offset = hours * 3600 + minutes * 60;
        let offset = if zone.starts_with('-') {
            -offset
        } else {
            offset
        };
        return Some((offset, None));
    }
    let offset = match zone.to_ascii_uppercase().as_str() {
        "UTC" | "GMT" | "UT" | "WET" => 0,
        "CET" | "BST" => 3600,
        "CEST" | "EET" => 2 * 3600,
        "EEST" | "MSK" => 3 * 3600,
        "IST" => 5 * 3600 + 1800,
        "EST" => -5 * 3600,
        "EDT" | "AST" => -4 * 3600,
        "CST" => -6 * 3600,
        "CDT" => -5 * 3600,
        "MST" | "PDT" => -7 * 3600,
        "MDT" => -6 * 3600,
        "PST" | "AKDT" => -8 * 3600,
        "AKST" => -9 * 3600,
        "HST" => -10 * 3600,
        "JST" | "KST" => 9 * 3600,
        "AEST" => 10 * 3600,
        "AEDT" => 11 * 3600,
        "NZST" => 12 * 3600,
        "NZDT" => 13 * 3600,
        _ => return None,
    };
    Some((offset, Some(offset)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heading(line: &str) -> StockHeading {
        parse_stock_heading(line)
            .expect("heading shape")
            .expect("valid heading")
    }

    fn refusal(line: &str) -> StockHeadingError {
        parse_stock_heading(line)
            .expect("heading shape")
            .expect_err("refused heading")
    }

    #[test]
    fn canonical_heading_parses_with_epoch_and_render_zone() {
        let parsed = heading("Mon Dec  1 12:00:00 UTC 2025 - Name <a@example.com>");
        assert_eq!((parsed.year, parsed.month, parsed.day), (2025, 12, 1));
        assert_eq!(parsed.author, "Name <a@example.com>");
        assert_eq!(parsed.render_offset, Some(0));
        // 2025-12-01 12:00:00 UTC.
        assert_eq!(parsed.epoch, 1_764_590_400);
    }

    #[test]
    fn stock_spellings_the_validation_parser_rejects_parse() {
        // No time: noon UTC, no render zone.
        let parsed = heading("Mon Dec  1 2025 - a@example.com");
        assert_eq!(parsed.epoch, 1_764_590_400);
        assert_eq!(parsed.render_offset, None);
        // `* ` prefix, no dash before the author.
        let parsed = heading("* Mon Dec  1 2025 Name <a@example.com>");
        assert_eq!(parsed.author, "Name <a@example.com>");
        // Case-insensitive weekday and month.
        let parsed = heading("mOn dEc 1 2025 a@example.com");
        assert_eq!((parsed.month, parsed.day), (12, 1));
        // Named zone shifts the epoch and is the render zone.
        let parsed = heading("Mon Dec  1 12:00:00 CET 2025 - a@example.com");
        assert_eq!(parsed.epoch, 1_764_590_400 - 3600);
        assert_eq!(parsed.render_offset, Some(3600));
        // Numeric zone shifts the epoch only.
        let parsed = heading("Mon Dec  1 12:00:00 +0530 2025 - a@example.com");
        assert_eq!(parsed.epoch, 1_764_590_400 - (5 * 3600 + 1800));
        assert_eq!(parsed.render_offset, None);
        // A leap second folds to the minute's end.
        let parsed = heading("Mon Dec  1 23:59:60 UTC 2025 - a@example.com");
        assert_eq!(parsed.epoch, 1_764_590_400 + 11 * 3600 + 59 * 60 + 59);
        // The written weekday is not trusted: 2025-12-01 is a
        // Monday, and a Sunday spelling still parses.
        assert_eq!(heading("Sun Dec  1 2025 - a@example.com").day, 1);
        // The author text is verbatim: repeated spaces and a
        // tab inside it survive, only the separator is stripped.
        assert_eq!(
            heading("Mon Dec  1 2025 - Name  <a@example.com>").author,
            "Name  <a@example.com>"
        );
        assert_eq!(
            heading("Mon Dec  1 2025 - Name\t<a@example.com>").author,
            "Name\t<a@example.com>"
        );
    }

    #[test]
    fn body_lines_are_not_headings() {
        assert_eq!(parse_stock_heading("- fix the thing"), None);
        assert_eq!(parse_stock_heading("Some prose line"), None);
        // An indented weekday line is a body continuation,
        // even when the rest is a valid heading.
        assert_eq!(parse_stock_heading("  Sun Java support"), None);
        assert_eq!(
            parse_stock_heading("  Mon Dec  1 2025 - a@example.com"),
            None
        );
        assert_eq!(parse_stock_heading(""), None);
        // A weekday alone has no month token: body, not a
        // malformed heading.
        assert_eq!(parse_stock_heading("Mon"), None);
    }

    #[test]
    fn malformed_headings_refuse_naming_the_field() {
        assert_eq!(
            refusal("Mon Foo  1 2025 - a@example.com"),
            StockHeadingError::BadMonth("Foo".to_owned())
        );
        assert_eq!(refusal("Mon Dec"), StockHeadingError::Incomplete);
        assert_eq!(
            refusal("Mon Dec x 2025 - a@example.com"),
            StockHeadingError::BadDay("x".to_owned())
        );
        // Signed numeric fields are not stock spellings: the
        // day, year, and time fields refuse naming the token,
        // like the signed zone above.
        assert_eq!(
            refusal("Mon Dec +1 2025 - a@example.com"),
            StockHeadingError::BadDay("+1".to_owned())
        );
        assert_eq!(
            refusal("Mon Dec 1 +2025 - a@example.com"),
            StockHeadingError::BadYear("+2025".to_owned())
        );
        assert_eq!(
            refusal("Mon Dec 1 12:00:00 UTC +2025 - a@example.com"),
            StockHeadingError::BadYear("+2025".to_owned())
        );
        assert_eq!(
            refusal("Mon Dec 1 +1:00:00 UTC 2025 - a@example.com"),
            StockHeadingError::BadTime("+1:00:00".to_owned())
        );
        assert_eq!(
            refusal("Mon Dec 1 12:+0:00 UTC 2025 - a@example.com"),
            StockHeadingError::BadTime("12:+0:00".to_owned())
        );
        assert_eq!(
            refusal("Mon Dec  1 25:00:00 UTC 2025 - a@example.com"),
            StockHeadingError::BadTime("25:00:00".to_owned())
        );
        assert_eq!(
            refusal("Mon Dec  1 1:02:03 UTC 2025 - a@example.com"),
            StockHeadingError::BadTime("1:02:03".to_owned())
        );
        assert_eq!(
            refusal("Mon Dec  1 12:00:00"),
            StockHeadingError::MissingZone
        );
        // A year immediately after the time is a missing zone,
        // not an unknown zone named by the year.
        assert_eq!(
            refusal("Mon Dec  1 12:00:00 2025 - a@example.com"),
            StockHeadingError::MissingZone
        );
        assert_eq!(
            refusal("Mon Dec  1 12:00:00 WEST 2025 - a@example.com"),
            StockHeadingError::UnknownZone("WEST".to_owned())
        );
        // A signed numeric token is a malformed zone, not a
        // year-shaped missing zone, even when its digits parse
        // as a year in range.
        for zone in ["+05300", "+2025", "-2025"] {
            assert_eq!(
                refusal(&format!("Mon Dec  1 12:00:00 {zone} 2025 - a@example.com")),
                StockHeadingError::UnknownZone(zone.to_owned()),
                "{zone}"
            );
        }
        assert_eq!(
            refusal("Mon Dec  1 year - a@example.com"),
            StockHeadingError::BadYear("year".to_owned())
        );
        assert_eq!(
            refusal("Mon Dec  1 1899 - a@example.com"),
            StockHeadingError::YearOutOfRange(1899)
        );
        assert_eq!(
            refusal("Mon Dec  1 2025 - No Mail Here"),
            StockHeadingError::AuthorWithoutMail("No Mail Here".to_owned())
        );
        assert_eq!(
            refusal("Sat Feb 30 2025 - a@example.com"),
            StockHeadingError::NonexistentDate {
                year: 2025,
                month: 2,
                day: 30
            }
        );
        // The refusal text names the field for the converter.
        assert!(
            refusal("Mon Dec  1 12:00:00 WEST 2025 - a@example.com")
                .to_string()
                .contains("no modelled offset")
        );
    }

    #[test]
    fn year_bounds_are_the_stock_bounds() {
        // Pre-epoch bound: 1900-01-01 noon UTC.
        assert_eq!(
            heading("Mon Jan  1 1900 - a@example.com").epoch,
            -2_208_945_600
        );
        assert_eq!(heading("Mon Jan  1 1900 - a@example.com").year, 1900);
        assert_eq!(heading("Fri Dec 31 9999 - a@example.com").year, 9999);
        assert_eq!(
            refusal("Mon Dec  1 10000 - a@example.com"),
            StockHeadingError::YearOutOfRange(10000)
        );
    }

    #[test]
    fn stock_rule_is_a_column_zero_prefix() {
        assert!(is_stock_rule("--------------"));
        assert!(is_stock_rule(
            "-------------------------------------------------------------------"
        ));
        // Prefix, not whole line: trailing text still separates.
        assert!(is_stock_rule("-------------- trailing"));
        assert!(is_stock_rule("========================"));
        assert!(is_stock_rule("======================== trailing"));
        assert!(!is_stock_rule("-------------"));
        assert!(!is_stock_rule("======================="));
        assert!(!is_stock_rule("  --------------"));
        assert!(!is_stock_rule("- item"));
    }

    #[test]
    fn zone_offsets_are_exact() {
        for (zone, offset) in [
            ("UTC", 0),
            ("GMT", 0),
            ("UT", 0),
            ("WET", 0),
            ("CET", 3600),
            ("BST", 3600),
            ("CEST", 2 * 3600),
            ("EET", 2 * 3600),
            ("EEST", 3 * 3600),
            ("MSK", 3 * 3600),
            ("IST", 5 * 3600 + 1800),
            ("EST", -5 * 3600),
            ("EDT", -4 * 3600),
            ("AST", -4 * 3600),
            ("CST", -6 * 3600),
            ("CDT", -5 * 3600),
            ("MST", -7 * 3600),
            ("PDT", -7 * 3600),
            ("MDT", -6 * 3600),
            ("PST", -8 * 3600),
            ("AKDT", -8 * 3600),
            ("AKST", -9 * 3600),
            ("HST", -10 * 3600),
            ("JST", 9 * 3600),
            ("KST", 9 * 3600),
            ("AEST", 10 * 3600),
            ("AEDT", 11 * 3600),
            ("NZST", 12 * 3600),
            ("NZDT", 13 * 3600),
        ] {
            assert_eq!(
                stock_zone_offset_seconds(zone),
                Some((offset, Some(offset))),
                "{zone}"
            );
        }
        assert_eq!(stock_zone_offset_seconds("+1400"), Some((14 * 3600, None)));
        assert_eq!(stock_zone_offset_seconds("-1400"), Some((-14 * 3600, None)));
        assert_eq!(
            stock_zone_offset_seconds("+0530"),
            Some((5 * 3600 + 1800, None))
        );
        assert_eq!(
            stock_zone_offset_seconds("-0530"),
            Some((-(5 * 3600 + 1800), None))
        );
        assert_eq!(stock_zone_offset_seconds("+0059"), Some((59 * 60, None)));
        assert_eq!(stock_zone_offset_seconds("-0059"), Some((-59 * 60, None)));
        // The stock bound is hours <= 14, so +1459 is the
        // largest accepted numeric offset, not +1400.
        assert_eq!(
            stock_zone_offset_seconds("+1459"),
            Some((14 * 3600 + 59 * 60, None))
        );
        assert_eq!(stock_zone_offset_seconds("+1500"), None);
        assert_eq!(stock_zone_offset_seconds("+1460"), None);
        assert_eq!(stock_zone_offset_seconds("+0060"), None);
        assert_eq!(stock_zone_offset_seconds("+05300"), None);
        assert_eq!(stock_zone_offset_seconds("-05300"), None);
        // Named zones are case-insensitive; unmodelled ones refuse.
        assert_eq!(stock_zone_offset_seconds("cet"), Some((3600, Some(3600))));
        assert_eq!(stock_zone_offset_seconds("utc"), Some((0, Some(0))));
        assert_eq!(stock_zone_offset_seconds("XYZ"), None);
        assert_eq!(stock_zone_offset_seconds("Z"), None);
    }

    #[test]
    fn parse_time_is_seconds_of_day() {
        assert_eq!(parse_time("00:00:00"), Some(0));
        assert_eq!(parse_time("01:02:03"), Some(3600 + 2 * 60 + 3));
        assert_eq!(parse_time("23:59:59"), Some(23 * 3600 + 59 * 60 + 59));
        assert_eq!(parse_time("23:59:60"), Some(23 * 3600 + 59 * 60 + 59));
        assert_eq!(parse_time("24:00:00"), None);
        assert_eq!(parse_time("12:60:00"), None);
        assert_eq!(parse_time("12:00:61"), None);
        assert_eq!(parse_time("1:02:03"), None);
    }
}
