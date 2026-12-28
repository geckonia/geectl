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
//!
//! The typed EVR ([`Evr`], [`compare_evr`]) is the same
//! ordering over the full `[epoch:]version[-release]`
//! spelling, parsed fail-closed: a consumer comparing EVRs
//! reads the one definition here instead of splitting the
//! spelling itself. [`compare_dependency_evr`] is the
//! dependency-bound reading of the same spelling (librpm
//! `rpmverOverlap`), where an unnamed release overlaps
//! instead of comparing as empty.

use std::cmp::Ordering;

use sandogasa_rpmvercmp::rpmvercmp;

/// Compare two versions with RPM version comparison semantics
/// (`rpmvercmp`, the `sandogasa-rpmvercmp` crate): the ordering OBS
/// itself uses. Neither side is normalized here — a `v` prefix is
/// stripped by the caller when the version came from prose (see
/// [`normalize_version_token`]), not by the comparison.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    rpmvercmp(a, b)
}

/// Whether one EVR component (a version or a release) is a
/// spelling RPM carries: it starts with an alphanumeric and
/// holds only alphanumerics and `.` `_` `+` `~` `^`. A `-` or
/// `:` inside a component is a separator spelled in the wrong
/// place, a macro or other character names no component, and
/// a leading `.`/`~`/`^` starts no version.
#[doc(hidden)]
pub fn is_evr_part(part: &str) -> bool {
    let mut chars = part.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '^'))
}

/// One RPM EVR — `[epoch:]version[-release]` — as typed
/// components. An absent epoch is `None`, distinct from an
/// explicit `0:`, and an absent release is `None`, distinct
/// from a stored empty one: the distinction is part of the
/// value, because the dependency-bound reading
/// ([`compare_dependency_evr`]) does not compare a release
/// either side leaves unnamed, while an unnamed epoch still
/// reads as 0 there. Ordering is
/// RPM's: epoch first (absent is 0), then version, then
/// release (absent compares as empty), each by `rpmvercmp`.
/// Equality is ordering equality: `1.0` and `0:1.0` are the
/// same EVR.
#[derive(Debug, Clone)]
pub struct Evr {
    /// The epoch, when the spelling names one.
    pub epoch: Option<u64>,
    /// The version component.
    pub version: String,
    /// The release component, when the spelling names one.
    pub release: Option<String>,
}

impl Evr {
    /// Parse one EVR spelling, fail-closed: `None` for a
    /// spelling no RPM EVR carries — an empty string, a
    /// non-numeric or overflowing epoch (never saturated: a
    /// bound RPM would not honour covers nothing), a second
    /// `:` or `-` separator, an empty release (`1.0-`), or a
    /// version or release outside the EVR charset (see
    /// `is_evr_part`). A non-numeric `:` prefix (`foo:1.0`) is
    /// not an epoch and not part of the version either; the
    /// PEP 440 `1!1.0` epoch spelling is an upstream-version
    /// spelling, not an EVR, and is refused the same way.
    pub fn parse(evr: &str) -> Option<Evr> {
        let (epoch, rest) = match evr.split_once(':') {
            Some((epoch, rest)) => {
                if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                (Some(epoch.parse::<u64>().ok()?), rest)
            }
            None => (None, evr),
        };
        if rest.contains(':') {
            return None;
        }
        let (version, release) = match rest.split_once('-') {
            Some((version, release)) => (version, Some(release)),
            None => (rest, None),
        };
        if !is_evr_part(version) || release.is_some_and(|release| !is_evr_part(release)) {
            return None;
        }
        Some(Evr {
            epoch,
            version: version.to_string(),
            release: release.map(str::to_string),
        })
    }
}

impl std::fmt::Display for Evr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(epoch) = self.epoch {
            write!(f, "{epoch}:")?;
        }
        write!(f, "{}", self.version)?;
        if let Some(release) = &self.release {
            write!(f, "-{release}")?;
        }
        Ok(())
    }
}

impl PartialEq for Evr {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Evr {}

impl PartialOrd for Evr {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Evr {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .unwrap_or(0)
            .cmp(&other.epoch.unwrap_or(0))
            .then_with(|| compare_versions(&self.version, &other.version))
            .then_with(|| {
                compare_versions(
                    self.release.as_deref().unwrap_or_default(),
                    other.release.as_deref().unwrap_or_default(),
                )
            })
    }
}

/// Compare two EVR spellings the way RPM does, fail-closed:
/// `None` when either spelling is not an EVR [`Evr::parse`]
/// accepts, never a guessed ordering. A caller comparing a
/// package EVR against a dependency bound reads
/// [`compare_dependency_evr`] instead: there a release
/// either side does not name is not compared.
pub fn compare_evr(a: &str, b: &str) -> Option<Ordering> {
    Some(Evr::parse(a)?.cmp(&Evr::parse(b)?))
}

/// Compare a package EVR against a dependency bound the way
/// RPM dependency overlap (`rpmverOverlap`) does, fail-closed:
/// `None` when either spelling is not an EVR [`Evr::parse`]
/// accepts, so a malformed bound covers nothing, never a
/// guessed ordering. The epoch always compares, an absent
/// epoch reading as 0 on both sides, before the version:
/// `3:2.0-1` is greater than an epoch-less `2.0` bound (it
/// does not satisfy `<= 2.0`) and `1:2.0-1` is greater than
/// `3.0` (it does not satisfy `< 3.0`). The release compares
/// only when both sides name it; a release omitted on either
/// side overlaps, reading equal at that component, so a
/// provider `2.0` satisfies `= 2.0-1` and a provider `2.0-1`
/// satisfies `= 2.0`, while two named releases still order.
/// This differs from [`compare_evr`] exactly there: an absent
/// release is not the empty release here.
pub fn compare_dependency_evr(evr: &str, bound: &str) -> Option<Ordering> {
    let evr = Evr::parse(evr)?;
    let bound = Evr::parse(bound)?;
    let ordering = evr
        .epoch
        .unwrap_or(0)
        .cmp(&bound.epoch.unwrap_or(0))
        .then_with(|| compare_versions(&evr.version, &bound.version));
    if ordering != Ordering::Equal {
        return Some(ordering);
    }
    match (&evr.release, &bound.release) {
        (Some(evr_release), Some(bound_release)) => {
            Some(compare_versions(evr_release, bound_release))
        }
        _ => Some(Ordering::Equal),
    }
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
#[doc(hidden)]
pub fn same_version(a: Option<&str>, b: Option<&str>) -> bool {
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
#[doc(hidden)]
pub struct VersionKey(String);

impl VersionKey {
    #[doc(hidden)]
    pub fn new(version: &str) -> Self {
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
    #[doc(hidden)]
    pub fn has_numeric_release(&self) -> bool {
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
pub fn is_version_token(token: &str) -> bool {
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
pub fn normalize_version_token(token: &str) -> String {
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
pub fn is_prerelease(version: &str) -> bool {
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
    fn evr_parse_reads_the_components_it_names() {
        let evr = Evr::parse("2:1.0-3").unwrap();
        assert_eq!(evr.epoch, Some(2));
        assert_eq!(evr.version, "1.0");
        assert_eq!(evr.release.as_deref(), Some("3"));
        assert_eq!(evr.to_string(), "2:1.0-3");
        // Absent components stay absent, distinct from explicit
        // zero/empty spellings.
        let evr = Evr::parse("1.0").unwrap();
        assert_eq!(evr.epoch, None);
        assert_eq!(evr.release, None);
        assert_eq!(evr.to_string(), "1.0");
        let evr = Evr::parse("0:1.0").unwrap();
        assert_eq!(evr.epoch, Some(0));
        assert_eq!(evr.to_string(), "0:1.0");
        // Tilde and caret components are EVR spellings.
        assert!(Evr::parse("1.0~rc1-1").is_some());
        assert!(Evr::parse("1.0^git1-1").is_some());
        assert!(Evr::parse("1.0+git_1-2.3").is_some());
    }

    #[test]
    fn evr_parse_refuses_spellings_no_evr_carries() {
        for evr in [
            "",
            "foo:1.0",
            "1!1.0",
            ":1.0",
            "1:2:3",
            "1.0-",
            "1.0-1-2",
            "-1",
            ".1.0",
            "~1.0",
            "1.0-.1",
            "1.0-%{dist}",
            "%{version}",
            "1.0 ",
            " 1.0",
            "18446744073709551616:1.0",
        ] {
            assert_eq!(Evr::parse(evr), None, "{evr:?}");
            assert_eq!(compare_evr(evr, "1.0"), None, "{evr:?}");
            assert_eq!(compare_evr("1.0", evr), None, "{evr:?}");
        }
    }

    #[test]
    fn evr_ordering_is_epoch_then_version_then_release() {
        // Epoch dominates version and release.
        assert_eq!(compare_evr("2:1.0-1", "1:9.9-9"), Some(Ordering::Greater));
        assert_eq!(compare_evr("1:1.0", "9.9"), Some(Ordering::Greater));
        // An absent epoch is epoch 0 for ordering and equality.
        assert_eq!(compare_evr("1.0", "0:1.0"), Some(Ordering::Equal));
        assert_eq!(Evr::parse("1.0"), Evr::parse("0:1.0"));
        // Version by rpmvercmp, then release by rpmvercmp.
        assert_eq!(compare_evr("1.10-1", "1.9-9"), Some(Ordering::Greater));
        assert_eq!(compare_evr("1.0-2", "1.0-10"), Some(Ordering::Less));
        assert_eq!(compare_evr("1.0~rc1-1", "1.0-1"), Some(Ordering::Less));
        // An absent release compares as empty: a named release
        // is newer, and the empty spelling itself is refused
        // above, never ordered.
        assert_eq!(compare_evr("1.0", "1.0-1"), Some(Ordering::Less));
        assert_eq!(compare_evr("1.0-1", "1.0"), Some(Ordering::Greater));
    }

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
        // Segment rules: numeric segments compare numerically
        // and beat alpha segments, alpha segments compare
        // lexically, leading zeros carry no weight, and
        // separators are skipped.
        assert_eq!(compare_versions("1.10", "1.9"), Ordering::Greater);
        assert_eq!(compare_versions("2.0", "10.0"), Ordering::Less);
        assert_eq!(compare_versions("1.01", "1.1"), Ordering::Equal);
        assert_eq!(compare_versions("1.0a", "1.0b"), Ordering::Less);
        assert_eq!(compare_versions("1.01", "1.0a"), Ordering::Greater);
        assert_eq!(compare_versions("1.0", "1-0"), Ordering::Equal);
        assert_eq!(compare_versions("1_0", "1.0"), Ordering::Equal);
        // `~` sorts before everything, including the end of
        // the string and a bare `~`; `^` sorts after the end
        // of the string but before any other segment.
        assert_eq!(compare_versions("1.0~rc1~git2", "1.0~rc1"), Ordering::Less);
        assert_eq!(compare_versions("~", "1.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0~", "1.0"), Ordering::Less);
        assert_eq!(compare_versions("~", "~"), Ordering::Equal);
        assert_eq!(compare_versions("1.0^git1", "1.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0^git1", "1.0.1"), Ordering::Less);
        // An empty spelling sorts before a real version.
        assert_eq!(compare_versions("", ""), Ordering::Equal);
        assert_eq!(compare_versions("", "1.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0", ""), Ordering::Greater);
    }

    #[test]
    fn dependency_bound_overlap_compares_epoch_and_named_releases() {
        use Ordering::*;
        // Epoch always compares, absent reading as 0 on both
        // sides, before the version (librpm rpmverOverlap):
        // a positive provider epoch is not ignored by an
        // epoch-less bound, so `3:2.0-1` does not satisfy
        // `<= 2.0` and `1:2.0-1` does not satisfy `< 3.0`.
        assert_eq!(compare_dependency_evr("3:2.0-1", "2.0"), Some(Greater));
        assert_eq!(compare_dependency_evr("1:2.0-1", "3.0"), Some(Greater));
        assert_eq!(compare_dependency_evr("5:1.0-1", "1.0-1"), Some(Greater));
        assert_eq!(compare_dependency_evr("0:2.0-1", "2.0"), Some(Equal));
        assert_eq!(compare_dependency_evr("2.0-1", "1:2.0"), Some(Less));
        assert_eq!(compare_dependency_evr("2.1-1", "2.0"), Some(Greater));
        assert_eq!(compare_dependency_evr("2:1.0-5", "2:1.0"), Some(Equal));
        assert_eq!(compare_dependency_evr("3:1.0-1", "2:1.0"), Some(Greater));
        assert_eq!(compare_dependency_evr("1.0-1", "0:1.0"), Some(Equal));
        assert_eq!(compare_dependency_evr("1:1.0-1", "0:1.0"), Some(Greater));
        // Release compares only when both sides name it; an
        // omission on either side overlaps (equal at that
        // component), so a provider `2.0` satisfies
        // `= 2.0-1` just as `2.0-1` satisfies `= 2.0`. This
        // is where overlap differs from `compare_evr`, which
        // reads an absent release as empty and orders it
        // below a named one.
        assert_eq!(compare_dependency_evr("2.0-1", "2.0"), Some(Equal));
        assert_eq!(compare_dependency_evr("2.0", "2.0-1"), Some(Equal));
        assert_eq!(compare_dependency_evr("2:1.0", "2:1.0-5"), Some(Equal));
        assert_eq!(compare_evr("2.0", "2.0-1"), Some(Less));
        // Two named releases still order.
        assert_eq!(compare_dependency_evr("1.0-2", "1.0-1"), Some(Greater));
        assert_eq!(compare_dependency_evr("1.0-1", "1.0-2"), Some(Less));
        assert_eq!(compare_dependency_evr("1.0-1", "1.0-1"), Some(Equal));
        // Malformed spellings cover nothing: an empty
        // release, a dash in the version, a second dash,
        // degenerate versions and an epoch that overflows
        // u64 are malformed, never saturated or split into a
        // covering bound.
        for (evr, bound) in [
            ("1.0-1", ""),
            ("1.0-1", "foo:1.0"),
            ("1.0-1", ":1.0"),
            ("1.0-1", "-1"),
            ("1.0-1", "1.0)"),
            ("", "1.0"),
            ("foo:1.0-1", "1.0"),
            ("2.0-1", "3.0-"),
            ("1.0-1", "1.0-1-2"),
            ("1.0-1", "1.0--1"),
            ("1.0-1", "."),
            ("1.0-1", "~"),
            ("1.0-1", "^"),
            ("1.0-1", "..."),
            ("1.0-1", ".1"),
            ("1.0-1", "99999999999999999999999:1.0"),
            ("3.0-", "3.0"),
            ("1.0-1-2", "1.0"),
        ] {
            assert_eq!(
                compare_dependency_evr(evr, bound),
                None,
                "{evr:?} vs {bound:?}"
            );
        }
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
