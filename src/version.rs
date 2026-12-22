//! One `Version` ordering, one version-token predicate, and one
//! pre-release predicate for the whole crate.
//!
//! The filing downgrade guard, the changelog validation, the
//! changelog generator, and the upstream-release checks all ask the
//! same three questions about a version — is it newer, is it a
//! version at all, is it a pre-release — and all share this one
//! rule set. Per-caller rules disagree: one ordering reads
//! `1.0 == 1.0.0` and `1.0.1-rc.1 < 1.0.1`, while RPM
//! says `1.0 < 1.0.0` and `1.0.1-rc.1 > 1.0.1` (a further segment
//! is newer to rpm; only `~` sorts before the release). RPM wins:
//! it is what OBS itself uses, so the guard must match it, and the
//! changelog checks must agree with the guard.

use std::cmp::Ordering;

use sandogasa_rpmvercmp::rpmvercmp;

/// Compare two versions with RPM version comparison semantics
/// (`rpmvercmp`, the `sandogasa-rpmvercmp` crate): the ordering OBS
/// itself uses. Neither side is normalized here — a `v` prefix is
/// stripped by the caller when the version came from prose (see
/// [`normalize_version_token`]), not by the comparison.
pub(crate) fn compare_versions(a: &str, b: &str) -> Ordering {
    rpmvercmp(a, b)
}

/// Strip a prose `v` prefix: a leading `v`/`V` is the changelog
/// prose spelling (`- Update to v2.0`), not part of the version —
/// but only when a digit follows. A bare `v` or a word starting
/// with `v` (`victory`) is not a version prefix: stripping it
/// would turn `v` into `""` and `victory` into `"ictory"`.
pub(crate) fn strip_prose_v(version: &str) -> &str {
    version
        .strip_prefix('v')
        .or_else(|| version.strip_prefix('V'))
        .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or(version)
}

/// Whether two spec `Version:` values name the same release: the
/// one RPM ordering through [`VersionKey`], so a leading `v` is
/// not a difference (`Version: v2.0` is `2.0`) while a trailing
/// `.0` is. `None` names no version, so it equals only `None`.
pub(crate) fn same_version(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => VersionKey::new(a) == VersionKey::new(b),
        (None, None) => true,
        _ => false,
    }
}

/// A version as an ordering key: two versions are the same key
/// exactly when [`compare_versions`] calls them equal. Used where
/// the changelog groups releases by version (headings, mentions,
/// crossed releases): `1.0` and `1.0.0` are different keys here,
/// as rpmvercmp orders them, not the same key as the script's
/// trailing-zero-dropping ordering did.
#[derive(Debug, Clone)]
pub(crate) struct VersionKey(String);

impl VersionKey {
    pub(crate) fn new(version: &str) -> Self {
        // A leading `v` is prose, not version: specs and changelog
        // text write `Version: v2.0` and `- Update to v2.0` for
        // the version `2.0` — the key strips it, when a digit
        // follows it, so the two name the same release, as the old
        // script ordering's leading-non-digit strip did.
        let version = strip_prose_v(version);
        Self(version.to_string())
    }

    /// Whether the version carries a numeric release part at all:
    /// a version with no digit in it (`"abc"`) has none, so it
    /// cannot be ordered against numeric releases and is skipped
    /// when releases are grouped by version.
    pub(crate) fn has_numeric_release(&self) -> bool {
        self.0.bytes().any(|b| b.is_ascii_digit())
    }
}

impl PartialEq for VersionKey {
    fn eq(&self, other: &Self) -> bool {
        compare_versions(&self.0, &other.0) == Ordering::Equal
    }
}

impl Eq for VersionKey {}

impl PartialOrd for VersionKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for VersionKey {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_versions(&self.0, &other.0)
    }
}

/// A token that reads as a version: an optional leading `v` (the
/// changelog prose spelling, `- Update to v2.0`), then a leading
/// digit, then version characters only. The same predicate the
/// generator's bullet reader and the validator's update-line reader
/// use, so a bullet one accepts the other reads too.
pub(crate) fn is_version_token(token: &str) -> bool {
    let token = strip_prose_v(token);
    let mut chars = token.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_digit()) {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '~' | '_'))
}

/// Normalize a version token taken from prose: a leading `v`
/// stripped, trailing punctuation stripped — `- Update to v2.0,`
/// names `2.0`, the version the spec carries. Sentence punctuation
/// (`!`, `?`) trims like a comma: `- Update 2.0!` names `2.0`
/// too, as the old loose first-token rule read it.
pub(crate) fn normalize_version_token(token: &str) -> String {
    let token = token.trim_end_matches(['.', ',', ':', ';', ')', ']', '!', '?']);
    strip_prose_v(token).to_string()
}

/// True when the version reads as a pre-release: a pre-release
/// marker at a segment boundary (the start, or after `.`/`-`/`_`/`~`)
/// or immediately after a digit (the PEP 440 spelling, `1.2rc1`,
/// `2.0a1`). One predicate for the script's boundary rule, the PEP
/// 440 no-separator rule, and the validator's rest rule: the
/// three readings of `1.2rc1` differ (boundary: no, PEP 440:
/// yes, rest: yes), as do their bare-marker readings.
///
/// The boundary rule has no tail requirement: `1.0-beta-1`,
/// `1.0-rc-2`, `1.0_beta_1` and `1.0-beta2x` are pre-releases, as
/// the old upstream rule read them. The tail rule (digits, then
/// the end or `.`/`+`) is the PEP 440 spelling only, so it applies
/// to after-digit matches — and to `c` at a boundary, which the old
/// boundary rule never named: a bare `b` or a `c` starting a word
/// (`1.0-codename`) is not a pre-release. (`preview` at a boundary
/// is already read by the `pre` prefix.)
pub(crate) fn is_prerelease(version: &str) -> bool {
    let lower = version.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    const BOUNDARY_MARKERS: [&str; 5] = ["rc", "alpha", "beta", "pre", "dev"];
    const TAIL_MARKERS: [&str; 9] = [
        "rc", "alpha", "beta", "pre", "preview", "dev", "a", "b", "c",
    ];
    let tail_ok = |after: &str| {
        let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        let tail = &after[digits..];
        tail.is_empty() || tail.starts_with(['.', '+'])
    };
    // Byte-indexed, so `i` must land on a char boundary or
    // `lower[i..]` panics on a non-ASCII version (`1.0-ü1`,
    // reachable via registry JSON) — iterate char starts.
    for (i, _) in lower.char_indices() {
        let at_boundary = i == 0 || matches!(bytes[i - 1], b'.' | b'-' | b'_' | b'~');
        let after_digit = i > 0 && bytes[i - 1].is_ascii_digit();
        if at_boundary {
            for marker in BOUNDARY_MARKERS {
                if lower[i..].starts_with(marker) {
                    return true;
                }
            }
            // `a`/`b` at a boundary need a non-empty all-digit
            // rest, as the old upstream rule read them.
            if matches!(bytes[i], b'a' | b'b') {
                let rest = &lower[i + 1..];
                if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
            }
            // `c` at a boundary follows the tail rule.
            if let Some(after) = lower[i..].strip_prefix('c')
                && tail_ok(after)
            {
                return true;
            }
        } else if after_digit {
            for marker in TAIL_MARKERS {
                if let Some(after) = lower[i..].strip_prefix(marker)
                    && tail_ok(after)
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_ordering_is_rpmvercmp() {
        // A trailing `.0` is a difference, and a further segment is
        // newer — only `~` sorts before the release.
        assert!(compare_versions("1.0", "1.0.0") == Ordering::Less);
        assert!(compare_versions("1.0.0", "1.0.1-rc.1") == Ordering::Less);
        assert!(compare_versions("1.0.1-rc.1", "1.0.1") == Ordering::Greater);
        assert!(compare_versions("1.0.1", "1.1") == Ordering::Less);
        assert!(compare_versions("1.2rc1", "1.2") == Ordering::Greater);
        assert!(compare_versions("1.0.1.RC1", "1.0.1") == Ordering::Greater);
        assert!(compare_versions("1.0~rc1", "1.0") == Ordering::Less);
        assert!(compare_versions("1.0", "1.00") == Ordering::Equal);
    }

    #[test]
    fn version_key_groups_by_the_ordering() {
        assert_ne!(VersionKey::new("1.0"), VersionKey::new("1.0.0"));
        assert_eq!(VersionKey::new("v2.0"), VersionKey::new("2.0"));
        assert_eq!(VersionKey::new("1.0"), VersionKey::new("1.00"));
        assert!(VersionKey::new("1.0") < VersionKey::new("1.0.0"));
        assert!(!VersionKey::new("abc").has_numeric_release());
        assert!(VersionKey::new("1.0").has_numeric_release());
        // A release literally versioned `0` keeps its numeric
        // release: the old script key skipped it (trailing zeros
        // dropped to an empty vector), but rpmvercmp orders `0`
        // fine, so the new grouping keeps it deliberately.
        assert!(VersionKey::new("0").has_numeric_release());
    }

    #[test]
    fn version_token_accepts_the_prose_spelling() {
        assert!(is_version_token("2.0"));
        assert!(is_version_token("v2.0"));
        assert!(is_version_token("1.0.1-rc.1"));
        assert!(!is_version_token("release"));
        assert!(!is_version_token("2.0!"));
        assert_eq!(normalize_version_token("v2.0,"), "2.0");
        assert_eq!(normalize_version_token("V2.0."), "2.0");
        assert_eq!(normalize_version_token("2.0!"), "2.0");
        assert_eq!(normalize_version_token("2.0?"), "2.0");
    }

    #[test]
    fn prose_v_strips_only_before_a_digit() {
        // A bare `v` or a word starting with `v` keeps its
        // letter: stripping unconditionally turned `v` into `""`
        // and `victory` into `"ictory"`.
        assert_eq!(VersionKey::new("v2.0"), VersionKey::new("2.0"));
        assert_ne!(VersionKey::new("victory"), VersionKey::new("ictory"));
        assert!(!VersionKey::new("v").has_numeric_release());
        assert!(!is_version_token("victory"));
        assert_eq!(normalize_version_token("v"), "v");
        assert_eq!(normalize_version_token("v2.0,"), "2.0");
        // Trailing punctuation only: a leading dot is not
        // trimmed, so the token is not a version at all.
        assert_eq!(normalize_version_token(".2.0"), ".2.0");
        assert!(!is_version_token(&normalize_version_token(".2.0")));
        assert!(same_version(Some("v2.0"), Some("2.0")));
        assert!(!same_version(Some("1.0"), Some("1.0.0")));
        assert!(same_version(None, None));
        assert!(!same_version(Some("2.0"), None));
    }

    #[test]
    fn prerelease_never_panics_on_non_ascii_versions() {
        // Non-ASCII versions arrive via registry JSON; the scan
        // iterates char starts, so a multi-byte character can
        // never land the byte index mid-character. The test pins
        // that property against future byte-indexing, not a past
        // panic: the old loop's slicing branches were already
        // guarded by ASCII boundary checks.
        for version in ["1.0-ü1", "2.0-✓", "1.0-β2", "1.0-ü-rc1"] {
            let _ = is_prerelease(version);
        }
        assert!(!is_prerelease("1.0-ü1"));
        assert!(!is_prerelease("1.0-β2"));
        assert!(is_prerelease("1.0-ü-rc1"));
    }

    #[test]
    fn prerelease_markers_cover_boundaries_and_pep440() {
        for version in [
            "1.0.0-beta.2",
            "3.0~dev1",
            "1.0-pre",
            "1.0.rc1",
            "2.0.0-alpha.1",
            "1.2rc1",
            "2.0a1",
            "4.0b2",
            "1.0-beta",
            "1.0.1-rc.1",
            // The boundary rule has no tail requirement: a marker
            // followed by `-<n>`, `_<n>` or junk is still a
            // pre-release, as the old upstream rule read it.
            "1.0-beta-1",
            "1.0-rc-2",
            "1.0_beta_1",
            "1.0-beta2x",
            "1.0-preview",
            "1.0-c1",
            // The boundary `pre` prefix reads `previewx` as a
            // pre-release, as the old upstream rule did.
            "1.0-previewx",
            // A boundary `a`/`b` with an all-digit rest.
            "1.0-a1",
            "1.0-b2",
            "1.0-a12",
        ] {
            assert!(is_prerelease(version), "{version}");
        }
        for version in [
            "1.2.3",
            "1.0",
            "2.0.0",
            "1.2.3-1",
            "1.2-3",
            // A `c` starting a word, a bare `b`, and a PEP 440
            // marker followed by junk are not pre-releases.
            "1.0-codename",
            "1.0-b",
            "1.2rc1x",
            // A boundary `a`/`b` whose rest is empty or not
            // all digits.
            "1.0-a",
            "1.0-a1x",
            "1.0-bx",
        ] {
            assert!(!is_prerelease(version), "{version}");
        }
    }
}
