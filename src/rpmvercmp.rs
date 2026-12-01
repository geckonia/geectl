//! RPM version comparison: the ordering rpm itself uses for
//! `Version:` strings, as implemented by `rpmvercmp` in rpm's
//! `lib/rpmvercmp.c`. The comparison splits each version into
//! segments of digits and letters, ignoring any other character
//! as a separator, and compares segment by segment:
//!
//! * a `~` sorts before everything, even the end of the string, so
//!   `1.0~rc1` is older than `1.0`;
//! * a `^` sorts after the end of the string but before any real
//!   segment, so `1.0^git1` is newer than `1.0` but older than
//!   `1.0.1` (and than `1.0a`);
//! * numeric segments compare numerically (leading zeros ignored),
//!   so `1.01` equals `1.1` and `2.0` is older than `10.0`;
//! * letter segments compare lexically, and a numeric segment is
//!   newer than a letter segment;
//! * when one version runs out first, the longer one is newer —
//!   except for the `~`/`^` rules above — so `1.0.1-rc.1` is newer
//!   than `1.0.1`: the `-rc.1` is a further segment, not a
//!   pre-release marker. (The changelog validator's `version_key`
//!   orders that pair the other way: it is the skill script's
//!   ordering, not rpm's, and must not be used here.)

use std::cmp::Ordering;

/// Compare two version strings with RPM version comparison
/// semantics. Total: any two strings order, so an unparsable
/// version is a caller error, never a comparison failure.
pub(crate) fn rpmvercmp(a: &str, b: &str) -> Ordering {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut i = 0;
    let mut j = 0;
    while i < a.len() || j < b.len() {
        // Separators — anything but a letter, a digit, `~` or `^`
        // — are skipped on both sides.
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' {
            j += 1;
        }
        // A `~` sorts before everything, even the end of the
        // string; a `^` sorts after the end but before any real
        // segment. Both sides carrying one cancel out.
        let a_tilde = i < a.len() && a[i] == b'~';
        let b_tilde = j < b.len() && b[j] == b'~';
        if a_tilde || b_tilde {
            if a_tilde && !b_tilde {
                return Ordering::Less;
            }
            if !a_tilde && b_tilde {
                return Ordering::Greater;
            }
            i += 1;
            j += 1;
            continue;
        }
        let a_caret = i < a.len() && a[i] == b'^';
        let b_caret = j < b.len() && b[j] == b'^';
        if a_caret || b_caret {
            // Exhaustion first: a caret sorts after the end
            // of the string, so the exhausted side is older.
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            if a_caret && b_caret {
                i += 1;
                j += 1;
                continue;
            }
            // One side carries `^`, the other a real segment:
            // the caret side is older.
            return if a_caret {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        // Both sides exhausted — after trailing separators
        // were skipped — the versions are equal: `1.0`
        // equals `1.0.`, and the empty version equals `.`.
        if i >= a.len() && j >= b.len() {
            return Ordering::Equal;
        }
        // One side exhausted: the longer version is newer.
        if i >= a.len() {
            return Ordering::Less;
        }
        if j >= b.len() {
            return Ordering::Greater;
        }
        // The next segment from each side: a run of digits, or a
        // run of letters — never a mixed run, so `a2` orders
        // against `a10` by the number, not the letters.
        let (a_end, a_numeric) = segment_end(a, i);
        let (b_end, b_numeric) = segment_end(b, j);
        let ord = match (a_numeric, b_numeric) {
            (true, true) => compare_numeric(&a[i..a_end], &b[j..b_end]),
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => a[i..a_end].cmp(&b[j..b_end]),
        };
        if ord != Ordering::Equal {
            return ord;
        }
        i = a_end;
        j = b_end;
    }
    Ordering::Equal
}

/// The end of the segment starting at `start`, and whether it is
/// numeric: a run of digits, or a run of letters.
fn segment_end(bytes: &[u8], start: usize) -> (usize, bool) {
    let numeric = bytes[start].is_ascii_digit();
    let mut end = start;
    while end < bytes.len()
        && bytes[end].is_ascii_alphanumeric()
        && bytes[end].is_ascii_digit() == numeric
    {
        end += 1;
    }
    (end, numeric)
}

/// Compare two digit runs numerically: leading zeros ignored, the
/// longer run wins, else lexical.
fn compare_numeric(a: &[u8], b: &[u8]) -> Ordering {
    let a = trim_leading_zeros(a);
    let b = trim_leading_zeros(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == b'0' {
        start += 1;
    }
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(a: &str, b: &str, expected: Ordering) {
        assert_eq!(rpmvercmp(a, b), expected, "{a:?} vs {b:?}");
        assert_eq!(rpmvercmp(b, a), expected.reverse(), "{b:?} vs {a:?}");
    }

    #[test]
    fn rpmvercmp_orders_plain_versions() {
        check("1.0", "1.0", Ordering::Equal);
        check("1.0", "2.0", Ordering::Less);
        // Trailing zeros are NOT dropped: the longer version is
        // newer, so `1.0.0` orders after `1.0` — the opposite of
        // the changelog validator's `version_key`, which drops
        // them. Verified against librpm 6.1.0's `rpmvercmp`.
        check("1.0.0", "1.0", Ordering::Greater);
        check("1.0", "1.0.1", Ordering::Less);
        check("2.0", "10.0", Ordering::Less);
        check("1.01", "1.1", Ordering::Equal);
        check("1.0-1", "1.0-2", Ordering::Less);
        check("1.0", "1.0-1", Ordering::Less);
    }

    #[test]
    fn rpmvercmp_tilde_sorts_before_the_release() {
        check("1.0~rc1", "1.0", Ordering::Less);
        check("1.0~rc1", "1.0~rc2", Ordering::Less);
        check("1.0~", "1.0", Ordering::Less);
    }

    #[test]
    fn rpmvercmp_caret_sorts_after_the_release() {
        check("1.0^", "1.0", Ordering::Greater);
        check("1.0^git1", "1.0", Ordering::Greater);
        check("1.0^git1", "1.0^git2", Ordering::Less);
        check("1.0~rc1^git1", "1.0~rc1", Ordering::Greater);
    }

    #[test]
    fn rpmvercmp_caret_sorts_before_a_real_segment() {
        // A caret sorts after the end of the string but
        // before any real segment: a snapshot is newer
        // than its base release but older than the next
        // release. Verified against librpm 6.1.0's
        // `rpmvercmp`.
        check("1.0^git1", "1.0.1", Ordering::Less);
        check("2.0^150825", "2.0.1", Ordering::Less);
        check("1.0^", "1.0.0", Ordering::Less);
        check("1.0^git1", "1.0a", Ordering::Less);
        check("1.0.0^1", "1.0.0.1", Ordering::Less);
    }

    #[test]
    fn rpmvercmp_trailing_separators_do_not_order() {
        // Once trailing separators are skipped both sides
        // are exhausted, so the versions are equal — not
        // older one way and newer the other. Verified
        // against librpm 6.1.0's `rpmvercmp`.
        check("1.0", "1.0.", Ordering::Equal);
        check("", ".", Ordering::Equal);
    }

    #[test]
    fn rpmvercmp_empty_and_non_ascii_versions() {
        // The empty version orders before any version,
        // after a bare `~` (a tilde sorts before
        // everything, even the end) and before a bare `^`
        // (a caret sorts after the end). Non-ASCII bytes
        // are separators, like any other non-alphanumeric
        // byte, so they never order on their own. Verified
        // against librpm 6.1.0's `rpmvercmp`.
        check("", "", Ordering::Equal);
        check("", "1.0", Ordering::Less);
        check("", "~", Ordering::Greater);
        check("", "^", Ordering::Less);
        check("1.0é", "1.0", Ordering::Equal);
        check("1.0α", "1.0a", Ordering::Less);
        check("é", "", Ordering::Equal);
        check("café", "cafe", Ordering::Less);
    }

    #[test]
    fn rpmvercmp_segments_split_letters_from_digits() {
        check("1.0a", "1.0b", Ordering::Less);
        check("1.0a1", "1.0a2", Ordering::Less);
        // The number decides, not the letters: `a2` is older than
        // `a10`, where a plain string comparison says otherwise.
        check("1.0a2", "1.0a10", Ordering::Less);
        // A numeric segment is newer than a letter segment.
        check("1.0.1", "1.0.a", Ordering::Greater);
    }

    #[test]
    fn rpmvercmp_rc_without_tilde_is_newer_not_older() {
        // The `-rc.1` is a further segment, so rpm orders it after
        // the release — the opposite of the changelog validator's
        // `version_key`, which is the skill script's ordering.
        check("1.0.1-rc.1", "1.0.1", Ordering::Greater);
    }
}
