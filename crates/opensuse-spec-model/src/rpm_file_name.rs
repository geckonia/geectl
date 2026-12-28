//! The literal RPM file-name grammar:
//! `name-version-release.arch.rpm`.
//!
//! One grammar, two judgements. A consumer listing candidate
//! binaries refuses a source RPM; a consumer predicting build
//! artifacts keeps it and classifies it. Both judgements read
//! the same literal shape, so the shape lives here and the
//! refusal policy stays in the consumer: [`RpmFileName::parse`]
//! carries the source spelling as the fact
//! [`RpmFileName::is_source`] and refuses nothing on policy
//! grounds.
//!
//! The accepted shape is the intersection of the grammars the
//! consumers derived independently, with version and release
//! read through the crate's EVR-part predicate
//! ([`crate::version`]): a spelling one consumer already
//! refused, or the EVR grammar refuses, parses to `None` here
//! rather than being judged twice in parallel. Every such
//! tightening fails closed at the consumer boundary —
//! incomplete candidate evidence, an unexpected artifact —
//! never a silently skipped binary. Component tails are
//! carried verbatim, not further judged: a name may end in
//! `-`, `.` or `+`, a version or release in `.`, `~`, `^` or
//! `+`, an arch in `_`. Those spellings parse and reach the
//! consumer spelled as they arrived; the tests pin them so
//! the bound is stated, not accidental.

use crate::version::is_evr_part;

/// One parsed RPM file name. The epoch is not part of a file
/// name, so no component carries a `:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmFileName {
    /// The package name: alphanumerics and `-._+`, not
    /// starting with `-`, `.`, or `+`. It may itself carry
    /// hyphens; version and release are the last two hyphen
    /// segments, neither of which carries a hyphen in RPM.
    pub name: String,
    /// The version component, an EVR part.
    pub version: String,
    /// The release component, an EVR part.
    pub release: String,
    /// The architecture: the final dot segment, lowercase
    /// alphanumerics and `_`, starting with an alphanumeric
    /// (`x86_64`, `noarch`, `src`, `nosrc`).
    pub arch: String,
}

impl RpmFileName {
    /// Parse one literal RPM file name, fail-closed: `None`
    /// for a spelling no RPM file name carries — a missing
    /// `.rpm` suffix, a directory component, an empty or
    /// out-of-charset component, an epoch colon, a macro
    /// `%`, whitespace, or a case/punctuation variant of an
    /// arch (`X86_64`, `x86-64`). A source arch parses like
    /// any other; refusing it is the consumer's policy.
    pub fn parse(file_name: &str) -> Option<RpmFileName> {
        let stem = file_name.strip_suffix(".rpm")?;
        let (name_version_release, arch) = stem.rsplit_once('.')?;
        if !is_arch(arch) {
            return None;
        }
        let (name_version, release) = name_version_release.rsplit_once('-')?;
        let (name, version) = name_version.rsplit_once('-')?;
        if !is_package_name(name) || !is_evr_part(version) || !is_evr_part(release) {
            return None;
        }
        Some(RpmFileName {
            name: name.to_string(),
            version: version.to_string(),
            release: release.to_string(),
            arch: arch.to_string(),
        })
    }

    /// Whether the arch spelling is a source arch (`src` or
    /// `nosrc`): a fact of the spelling, not a judgement.
    pub fn is_source(&self) -> bool {
        matches!(self.arch.as_str(), "src" | "nosrc")
    }
}

/// The package-name component: alphanumerics and `-._+`, not
/// starting with `-`, `.`, or `+`. A leading `_` parses;
/// `~` and `^` refuse — they are EVR characters, and one in
/// the name segment means the segments split wrong. A
/// bare-token judge drawing those edges the other way for
/// its own judged-or-skipped policy is a different
/// predicate, not a substitute for this one.
fn is_package_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '+'))
}

/// The arch component: lowercase alphanumerics and `_`,
/// starting with an alphanumeric.
fn is_arch(arch: &str) -> bool {
    let mut chars = arch.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::RpmFileName;

    #[test]
    fn parses_the_components_it_names() {
        let parsed = RpmFileName::parse("libfoo1-1.2-3.x86_64.rpm").unwrap();
        assert_eq!(parsed.name, "libfoo1");
        assert_eq!(parsed.version, "1.2");
        assert_eq!(parsed.release, "3");
        assert_eq!(parsed.arch, "x86_64");
        assert!(!parsed.is_source());
        // Hyphens belong to the name; version and release are
        // the last two segments, `~`/`^` included.
        let parsed = RpmFileName::parse("foo-bar-baz-2.0~rc1-1.1.noarch.rpm").unwrap();
        assert_eq!(parsed.name, "foo-bar-baz");
        assert_eq!(parsed.version, "2.0~rc1");
        assert_eq!(parsed.release, "1.1");
        assert_eq!(parsed.arch, "noarch");
        // Dots, `+`, and `_` in the name, a microarch level in
        // the arch.
        let parsed = RpmFileName::parse("foo.bar+baz_qux-1^2-3_4.x86_64_v2.rpm").unwrap();
        assert_eq!(parsed.name, "foo.bar+baz_qux");
        assert_eq!(parsed.version, "1^2");
        assert_eq!(parsed.release, "3_4");
        assert_eq!(parsed.arch, "x86_64_v2");
    }

    #[test]
    fn parses_recorded_spellings() {
        // Uppercase and digit-start names, a dist-style dotted
        // release: real spellings the moved grammar must not
        // drift on.
        let parsed = RpmFileName::parse("ImageMagick-7.1-1.x86_64.rpm").unwrap();
        assert_eq!(parsed.name, "ImageMagick");
        let parsed = RpmFileName::parse("389-ds-base-2.4-1.1lp156.2.1.x86_64.rpm").unwrap();
        assert_eq!(parsed.name, "389-ds-base");
        assert_eq!(parsed.version, "2.4");
        assert_eq!(parsed.release, "1.1lp156.2.1");
        // A digit-start arch parses like any other arch
        // spelling; refusing one is consumer policy.
        let parsed = RpmFileName::parse("foo-1-1.64bit.rpm").unwrap();
        assert_eq!(parsed.arch, "64bit");
    }

    #[test]
    fn component_tails_are_carried_verbatim() {
        // The stated bound: tails are not further judged, so
        // these parse with every component spelled as it
        // arrived — nothing silently skipped or re-split.
        for (file_name, name, version, release, arch) in [
            ("foo.-1-1.x86_64.rpm", "foo.", "1", "1", "x86_64"),
            ("foo+-1-1.x86_64.rpm", "foo+", "1", "1", "x86_64"),
            ("foo--1-1.x86_64.rpm", "foo-", "1", "1", "x86_64"),
            ("_foo-1-1.x86_64.rpm", "_foo", "1", "1", "x86_64"),
            ("foo-1~-1^.x86_64.rpm", "foo", "1~", "1^", "x86_64"),
            ("foo-1-1..x86_64.rpm", "foo", "1", "1.", "x86_64"),
            ("foo-1-1.x86_64_.rpm", "foo", "1", "1", "x86_64_"),
        ] {
            let parsed = RpmFileName::parse(file_name).unwrap();
            assert_eq!(
                (
                    parsed.name.as_str(),
                    parsed.version.as_str(),
                    parsed.release.as_str(),
                    parsed.arch.as_str()
                ),
                (name, version, release, arch),
                "{file_name}"
            );
        }
    }

    #[test]
    fn source_arch_is_a_fact_not_a_refusal() {
        for arch in ["src", "nosrc"] {
            let parsed = RpmFileName::parse(&format!("demo-1-1.{arch}.rpm")).unwrap();
            assert!(parsed.is_source(), "{arch}");
        }
        // The OBS build-requirements shape: the release carries
        // the `.buildreqs` segment, the arch stays `nosrc`.
        let parsed = RpmFileName::parse("demo-1-1.buildreqs.nosrc.rpm").unwrap();
        assert_eq!(parsed.release, "1.buildreqs");
        assert!(parsed.is_source());
    }

    #[test]
    fn refuses_spellings_no_rpm_file_name_carries() {
        for bad in [
            "",
            "_buildenv",
            "rpmlint.log",
            "foo.rpm",
            "foo-1.0.x86_64.rpm",
            "foo-1.0-1.x86_64.RPM",
            "RPMS/x86_64/foo-1-1.x86_64.rpm",
            // Empty components.
            "-1.0-1.x86_64.rpm",
            "foo--1.x86_64.rpm",
            "foo-1.0-.x86_64.rpm",
            "foo-1-1..rpm",
            // Name outside its charset or starting punctuation.
            "-demo-1-1.x86_64.rpm",
            ".demo-1-1.x86_64.rpm",
            "+demo-1-1.x86_64.rpm",
            "a/b-1-1.x86_64.rpm",
            "foo~bar-1-1.x86_64.rpm",
            "foo%{bar}-1-1.x86_64.rpm",
            // Epoch colon, in version or name.
            "demo-1:2-3.x86_64.rpm",
            "1:demo-1-1.x86_64.rpm",
            // Version/release outside the EVR-part grammar.
            "demo-.1-1.x86_64.rpm",
            "demo-~1-1.x86_64.rpm",
            "demo-1-.1.x86_64.rpm",
            // Arch case/punctuation variants and padding.
            "foo-1-1.X86_64.rpm",
            "foo-1-1.x86-64.rpm",
            "foo-1-1._x86_64.rpm",
            "foo-1-1.SRC.rpm",
            "foo-1-1. x86_64.rpm",
            "foo bar-1-1.x86_64.rpm",
            "foo-1 -1.x86_64.rpm",
            "foo\t-1-1.x86_64.rpm",
            "foo-1-1.x86_64.rpm ",
        ] {
            assert_eq!(RpmFileName::parse(bad), None, "{bad}");
        }
    }
}
