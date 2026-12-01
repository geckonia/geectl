//! Parsing of spec files: the tags and lists the validation rules
//! and the generator read — `Name:`, `Version:`, `License:`,
//! `%changelog`, subpackages (`%package`), `Source:`/`Patch:` values,
//! and `Requires:`/`BuildRequires:` lines. First occurrence wins for
//! the tags; a value is the rest of the line, trimmed, macros left
//! as-is.

/// The parsed facts of one spec file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecInfo {
    pub name: Option<String>,
    pub version: Option<String>,
    pub license: Option<String>,
    pub has_changelog: bool,
    /// Whether the spec carries a `%check` section.
    pub has_check: bool,
    /// Full subpackage names (the main package name included only
    /// when a bare `%package` names it; see [`parse_spec`]).
    pub subpackages: Vec<String>,
    /// `Source:` values, in order.
    pub sources: Vec<String>,
    /// `Patch:` values, in order.
    pub patches: Vec<String>,
    /// `Requires:` values (any qualifier), in order.
    pub requires: Vec<String>,
    /// `BuildRequires:` values, in order.
    pub build_requires: Vec<String>,
}

fn tag_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(tag)?;
    let rest = rest.strip_prefix(':')?;
    Some(rest.trim())
}

/// Parse a spec file's text.
pub fn parse_spec(text: &str) -> SpecInfo {
    let mut info = SpecInfo::default();
    for line in text.lines() {
        if info.name.is_none() {
            if let Some(value) = tag_value(line, "Name") {
                if !value.is_empty() {
                    info.name = Some(value.to_string());
                }
            }
        }
        if info.version.is_none() {
            if let Some(value) = tag_value(line, "Version") {
                if !value.is_empty() {
                    info.version = Some(value.to_string());
                }
            }
        }
        if info.license.is_none() {
            if let Some(value) = tag_value(line, "License") {
                if !value.is_empty() {
                    info.license = Some(value.to_string());
                }
            }
        }
        let trimmed = line.trim_start();
        if trimmed == "%changelog"
            || trimmed.starts_with("%changelog ")
            || trimmed.starts_with("%changelog\t")
        {
            info.has_changelog = true;
        }
        if trimmed == "%check" || trimmed.starts_with("%check ") || trimmed.starts_with("%check\t")
        {
            info.has_check = true;
        }
        if trimmed == "%package"
            || trimmed.starts_with("%package ")
            || trimmed.starts_with("%package\t")
        {
            let args: Vec<&str> = trimmed.split_whitespace().skip(1).collect();
            let main = info.name.clone().unwrap_or_default();
            let sub = subpackage_name(&main, &args);
            if let Some(sub) = sub {
                if !info.subpackages.contains(&sub) {
                    info.subpackages.push(sub);
                }
            }
        }
        if let Some(value) = tag_value(line, "Source") {
            // `Source:` with no number, or `Source0:` etc. — the tag
            // prefix match above takes the longest tag only when the
            // line starts with it; numbered forms need the digit
            // stripped first.
            info.sources.push(value.to_string());
        } else if let Some(value) = numbered_tag_value(line, "Source") {
            info.sources.push(value.to_string());
        }
        if let Some(value) = tag_value(line, "Patch") {
            info.patches.push(value.to_string());
        } else if let Some(value) = numbered_tag_value(line, "Patch") {
            info.patches.push(value.to_string());
        }
        if let Some(value) = requires_value(line, "Requires") {
            info.requires.push(value.to_string());
        }
        if let Some(value) = requires_value(line, "BuildRequires") {
            info.build_requires.push(value.to_string());
        }
    }
    info
}

/// `Source0:` / `Patch12:` forms: the tag plus digits, then `:`.
fn numbered_tag_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(tag)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    let rest = rest[digits.len()..].strip_prefix(':')?;
    let value = rest.trim();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// `Requires:` / `BuildRequires:`, with an optional `(qualifier)`.
fn requires_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(tag)?;
    let rest = if let Some(rest) = rest.strip_prefix('(') {
        let (_, after) = rest.split_once(')')?;
        after
    } else {
        rest
    };
    let rest = rest.strip_prefix(':')?;
    let value = rest.trim();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// The subpackage a `%package` line names: `-n <name>` is the full
/// name, a bare argument is `<main>-<arg>`, no argument is the main
/// package itself. `None` when the line carries only flags and no
/// name (a bare `%package` before `Name:` is known).
fn subpackage_name(main: &str, args: &[&str]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if arg == "-n" {
            return args.get(i + 1).map(|name| (*name).to_string());
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if main.is_empty() {
            return None;
        }
        return Some(format!("{main}-{arg}"));
    }
    if main.is_empty() {
        None
    } else {
        Some(main.to_string())
    }
}

/// A `%{macro}` in a `Source:`/`Patch:` value matches any run of
/// characters; the rest matches literally. A small glob: `*` matches
/// any run, `?` one character.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    glob_here(&pat, 0, &txt, 0)
}

/// Iterative `*`/`?` glob: the recursive version backtracked over
/// every split per `*` (exponential worst case). The star remembers
/// where it started and the match restarts from there, consuming one
/// more character per retry — linear in the text per star.
fn glob_here(pat: &[char], mut pi: usize, txt: &[char], mut ti: usize) -> bool {
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            while pi < pat.len() && pat[pi] == '*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_ti = ti;
        } else if let Some(restart) = star_pi {
            pi = restart;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Placeholder for a literal `%` from an escaped `%%` (see
/// [`expand_known_macros`]): a control character no filename
/// carries, so the glob stage cannot mistake it for a macro start.
/// Restored to `%` in [`source_value_matches`] once the `%{...}`
/// to `*` conversion is done.
const ESCAPED_PERCENT: char = '\u{1}';

/// A `Source:`/`Patch:` value as a glob: macros become `*` —
/// `%{...}` and bare `%name` alike — `%%` is a literal `%`, and only
/// the basename is matched (values are usually bare filenames,
/// sometimes a URL). The bare/`%%` normalization is the same one the
/// expanded matcher uses ([`expand_known_macros`] with nothing
/// pinned), so the two agree on the same entry/file pair and differ
/// only in the pinning: the expanded matcher expands `%{name}`/
/// `%{version}` to the spec's values, this one wildcards them.
pub(crate) fn source_value_matches(value: &str, file: &str) -> bool {
    let base = value.rsplit('/').next().unwrap_or(value);
    let normalized = expand_known_macros(base, None, None);
    let mut pattern = String::new();
    let mut rest = normalized.as_str();
    while let Some(idx) = rest.find("%{") {
        pattern.push_str(&rest[..idx]);
        pattern.push('*');
        match rest[idx + 2..].find('}') {
            Some(end) => rest = &rest[idx + 2 + end + 1..],
            None => {
                rest = "";
                break;
            }
        }
    }
    pattern.push_str(rest);
    // An escaped `%%` arrives here as the [`ESCAPED_PERCENT`]
    // placeholder (see [`expand_known_macros`]): restore the literal
    // `%` now that no `%{...}` is left to turn into `*`, so the
    // escaped text matches literally instead of through the glob.
    let pattern = pattern.replace(ESCAPED_PERCENT, "%");
    glob_match(&pattern, file)
}

/// Expand the macros the spec itself pins — `%{name}`/`%name` and
/// `%{version}`/`%version` — in a `Source:`/`Patch:` value, leaving
/// every other macro in place for the glob: an unknown braced macro
/// stays literal (the glob turns it into `*`), an unknown bare macro
/// becomes `*` directly, and a lone `%` stays literal. A macro name
/// runs to the first character that cannot be part of one, so
/// `%name_suffix` is one unknown macro, never `%name` plus a suffix.
fn expand_known_macros(value: &str, name: Option<&str>, version: Option<&str>) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 1..];
        if let Some(braced) = after.strip_prefix('{') {
            match braced.find('}') {
                Some(end) => {
                    let macro_name = &braced[..end];
                    let replacement = match macro_name {
                        "name" => name,
                        "version" => version,
                        _ => None,
                    };
                    match replacement {
                        Some(text) => out.push_str(text),
                        None => {
                            out.push_str("%{");
                            out.push_str(macro_name);
                            out.push('}');
                        }
                    }
                    rest = &braced[end + 1..];
                }
                None => {
                    // Unterminated `%{`: keep the rest literally; the
                    // glob below turns it into a trailing `*`.
                    out.push_str(&rest[idx..]);
                    rest = "";
                }
            }
        } else {
            let len: usize = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .map(char::len_utf8)
                .sum();
            if len == 0 {
                // `%%` is a literal `%`: consume both, so the text
                // after it is never read as a macro — and emit the
                // placeholder, not `%`, so the glob stage does not
                // read a `%{...}` that follows as a macro either:
                // `foo-%%{version}.tar.gz` names the file literally
                // called `foo-%{version}.tar.gz`, not `foo-*.tar.gz`.
                // A lone `%` at the end (or before a space) stays
                // literal.
                if let Some(stripped) = after.strip_prefix('%') {
                    out.push(ESCAPED_PERCENT);
                    rest = stripped;
                } else {
                    out.push('%');
                    rest = after;
                }
                continue;
            }
            let macro_name = &after[..len];
            let replacement = match macro_name {
                "name" => name,
                "version" => version,
                _ => None,
            };
            match replacement {
                Some(text) => out.push_str(text),
                None => out.push('*'),
            }
            rest = &after[len..];
        }
    }
    out.push_str(rest);
    out
}

/// A `Source:`/`Patch:` value matched against a committed file with
/// the spec's own `Name:`/`Version:` pinned: `%{name}` and
/// `%{version}` (braced or bare) expand to the spec's values when the
/// spec names them and must then match literally; any other macro
/// still becomes `*`, as in [`source_value_matches`]. The plain glob
/// cannot tell `foo-2.0.tar.gz` from `foo-1.0.tar.gz` when the value
/// only says `%{version}`; pinning the version catches exactly that
/// drift — a Source: naming one version while another is committed.
/// A value the spec cannot pin (no `Name:`/`Version:`, or only
/// unknown macros) falls back to the plain glob, and is never failed
/// over a macro the leaf cannot resolve.
pub(crate) fn source_value_matches_expanded(
    value: &str,
    file: &str,
    name: Option<&str>,
    version: Option<&str>,
) -> bool {
    let expanded = expand_known_macros(value, name, version);
    source_value_matches(&expanded, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        %{name}-%{version}.tar.gz\nSource1:        foo.service\nPatch0:         fix-crash.patch\nBuildRequires:  pkgconfig\nRequires:       bar >= 1.0\n%package -n foo-doc\nSummary: docs\n%package devel\nSummary: devel\n%changelog\n";

    #[test]
    fn parse_spec_reads_tags_sources_and_subpackages() {
        let info = parse_spec(SPEC);
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.version.as_deref(), Some("2.0"));
        assert_eq!(info.license.as_deref(), Some("GPL-3.0-only"));
        assert!(info.has_changelog);
        assert_eq!(info.sources, ["%{name}-%{version}.tar.gz", "foo.service"]);
        assert_eq!(info.patches, ["fix-crash.patch"]);
        assert_eq!(info.build_requires, ["pkgconfig"]);
        assert_eq!(info.requires, ["bar >= 1.0"]);
        assert_eq!(info.subpackages, ["foo-doc", "foo-devel"]);
    }

    #[test]
    fn parse_spec_without_a_changelog_reports_it() {
        let info = parse_spec("Name: foo\nVersion: 1.0\n");
        assert!(!info.has_changelog);
        assert_eq!(info.subpackages, Vec::<String>::new());
    }

    #[test]
    fn numbered_tags_parse() {
        assert_eq!(
            numbered_tag_value("Source12: foo.tar.gz", "Source"),
            Some("foo.tar.gz")
        );
        assert_eq!(numbered_tag_value("Source: foo.tar.gz", "Source"), None);
        assert_eq!(
            numbered_tag_value("Patch0: a.patch", "Patch"),
            Some("a.patch")
        );
    }

    #[test]
    fn qualified_requires_parse() {
        assert_eq!(
            requires_value("Requires(post): /bin/sh", "Requires"),
            Some("/bin/sh")
        );
        assert_eq!(requires_value("Requires: bar", "Requires"), Some("bar"));
        assert_eq!(requires_value("BuildRequires: pkgconfig", "Requires"), None);
    }

    #[test]
    fn glob_matches_macros() {
        assert!(source_value_matches(
            "foo-%{version}.tar.gz",
            "foo-2.0.tar.gz"
        ));
        assert!(glob_match("*.patch", "fix-crash.patch"));
        assert!(!glob_match("foo-*.tar.gz", "bar-2.0.tar.gz"));
        assert!(source_value_matches(
            "%{name}-%{version}.tar.gz",
            "foo-2.0.tar.gz"
        ));
        // A raw `%%` keeps its literal `%`: the `%{...}` after it
        // still becomes `*`, but the `%` itself must match.
        assert!(source_value_matches(
            "foo-%%{version}.tar.gz",
            "foo-%{version}.tar.gz"
        ));
        assert!(!source_value_matches(
            "foo-%%{version}.tar.gz",
            "foo-2.0.tar.gz"
        ));
    }

    #[test]
    fn plain_and_expanded_matchers_agree_on_bare_macros_and_escaped_percent() {
        // The plain glob and the expanded matcher must agree on the
        // same entry/file pair: a bare `%name`/`%version` is a macro
        // in both, and `%%` is a literal `%` in both, so the
        // `%{version}` after it is literal text, not a macro.
        let name = Some("foo");
        let version = Some("2.0");
        // Bare macros: both match the file the spec names.
        assert!(source_value_matches(
            "%name-%version.tar.gz",
            "foo-2.0.tar.gz"
        ));
        assert!(source_value_matches_expanded(
            "%name-%version.tar.gz",
            "foo-2.0.tar.gz",
            name,
            version
        ));
        // `%%`: both match only the file literally called
        // `foo-%{version}.tar.gz` — never `foo-%2.0.tar.gz`, where
        // the plain glob used to over-match (`foo-%*.tar.gz`).
        assert!(source_value_matches(
            "foo-%%{version}.tar.gz",
            "foo-%{version}.tar.gz"
        ));
        assert!(source_value_matches_expanded(
            "foo-%%{version}.tar.gz",
            "foo-%{version}.tar.gz",
            name,
            version
        ));
        assert!(!source_value_matches(
            "foo-%%{version}.tar.gz",
            "foo-%2.0.tar.gz"
        ));
        assert!(!source_value_matches_expanded(
            "foo-%%{version}.tar.gz",
            "foo-%2.0.tar.gz",
            name,
            version
        ));
    }

    #[test]
    fn glob_match_handles_many_stars_without_backtracking_blowup() {
        // `*a*a*a*a*b` against a long run of `a`s: the recursive
        // matcher tried every split per `*` (exponential). The
        // iterative one restarts from the last star instead.
        assert!(glob_match("*a*a*a*a*b", "aaaab"));
        assert!(!glob_match("*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaa"));
        assert!(glob_match("*a*a*a*a*", "aaaaaaaaaaaaaaaaaaaa"));
        assert!(glob_match("foo-*.tar.gz", "foo-2.0.tar.gz"));
        assert!(!glob_match("foo-*.tar.gz", "foo-2.0.tar"));
        assert!(glob_match("foo-?.tar.gz", "foo-2.tar.gz"));
        assert!(!glob_match("foo-?.tar.gz", "foo-20.tar.gz"));
        // Eight stars against 25 `a`s: the recursive matcher tried
        // every split per `*` (seconds); the iterative one restarts
        // from the last star instead.
        let many_a = "a".repeat(25);
        assert!(!glob_match("*a*a*a*a*a*a*a*a*b", &many_a));
        assert!(glob_match("*a*a*a*a*a*a*a*a*", &many_a));
    }

    #[test]
    fn expanded_match_pins_name_and_version() {
        // The plain glob passes both versions for `%{version}`; the
        // expanded match pins the spec's version, so only the
        // committed file the spec names matches.
        assert!(source_value_matches_expanded(
            "%{name}-%{version}.tar.gz",
            "foo-2.0.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
        assert!(!source_value_matches_expanded(
            "%{name}-%{version}.tar.gz",
            "foo-1.0.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
        // A literal URL names its version outright: a committed file
        // carrying another version never matches.
        assert!(source_value_matches_expanded(
            "https://example.com/foo-2.0.tar.gz",
            "foo-2.0.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
        assert!(!source_value_matches_expanded(
            "https://example.com/foo-2.0.tar.gz",
            "foo-1.0.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
    }

    #[test]
    fn expanded_match_falls_back_to_the_glob_when_it_cannot_pin() {
        // No Name:/Version: in the spec: the macros stay wildcards.
        assert!(source_value_matches_expanded(
            "%{name}-%{version}.tar.gz",
            "foo-2.0.tar.gz",
            None,
            None,
        ));
        // An unknown macro stays a wildcard, braced or bare.
        assert!(source_value_matches_expanded(
            "foo-%{unknown}.tar.gz",
            "foo-3.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
        assert!(source_value_matches_expanded(
            "libfoo-%unknown.tar.gz",
            "libfoo-3.tar.gz",
            Some("libfoo"),
            Some("2.0"),
        ));
        // Bare `%name`/`%version` expand too; `%name_suffix` is one
        // unknown macro, never `%name` plus a suffix.
        assert!(source_value_matches_expanded(
            "%name-%version.tar.gz",
            "foo-2.0.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
        assert!(source_value_matches_expanded(
            "foo-%name_suffix.tar.gz",
            "foo-bar.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
        // An unterminated `%{` degrades to a trailing wildcard.
        assert!(source_value_matches_expanded(
            "foo-%{version.tar.gz",
            "foo-2.0.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
        // `%%` is a literal `%`: the text after it is never a macro.
        assert!(source_value_matches_expanded(
            "foo-%%{version}.tar.gz",
            "foo-%{version}.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
        // ... and it never matches through the glob: only the file
        // literally named `foo-%{version}.tar.gz` matches, never a
        // file carrying the expanded version.
        assert!(!source_value_matches_expanded(
            "foo-%%{version}.tar.gz",
            "foo-2.0.tar.gz",
            Some("foo"),
            Some("2.0"),
        ));
    }
}
