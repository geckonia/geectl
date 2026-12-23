//! Parsing of spec files: the tags and lists the validation rules
//! and the generator read — `Name:`, `Version:`, `Epoch:`,
//! `Release:`, `License:`, `%changelog`, subpackages (`%package`),
//! `Source:`/`Patch:` values, and `Requires:`/`BuildRequires:`
//! lines. First occurrence wins for the tags; a value is the rest
//! of the line, trimmed, macros left as-is.

use crate::text::has_suffix_ci;

/// The parsed facts of one spec file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecInfo {
    pub name: Option<String>,
    pub version: Option<String>,
    /// The full remainder of the `Version:` line the version came
    /// from, for the version-tag rule: rpm rejects a multi-token
    /// `Version:` outright, so the rule flags it — and the rule
    /// can only see it in the raw remainder, since `version`
    /// already holds the first token.
    pub version_raw: Option<String>,
    /// The first `Epoch:` value, first token only, macros left
    /// as-is. `None` when the spec carries no `Epoch:` tag;
    /// `Some("")` when the tag stands with no value (or only a
    /// comment): present-but-empty is a malformed epoch a judge
    /// must refuse, not an absent epoch it may read as 0.
    pub epoch: Option<String>,
    /// The first `Release:` value, first token only, macros
    /// left as-is (`0%{?dist}` stays spelled that way). `None`
    /// when the spec carries no `Release:` tag; `Some("")`
    /// when the tag stands with no value.
    pub release: Option<String>,
    pub license: Option<String>,
    /// The first `URL:` line, first token only: a URL is one
    /// token, and a trailing comment is not part of it — the same
    /// first-token rule `version` already follows.
    pub url: Option<String>,
    /// The primary source: the first `Source0:` value, else the
    /// first bare `Source:` value, first token only — the
    /// upstream-detection read.
    pub source0: Option<String>,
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
    /// Whether each `Requires:` value sits inside a `%if` /
    /// `%ifarch` / `%ifnarch` / `%ifos` / `%ifnos` block, in the
    /// same order as `requires`: the condition is not evaluated
    /// (see [`parse_spec`]).
    pub requires_conditional: Vec<bool>,
    /// `Provides:` values, in order.
    pub provides: Vec<String>,
    /// `BuildRequires:` values, in order.
    pub build_requires: Vec<String>,
    /// The `Name:` values of the other spec files merged into
    /// this one (see [`SpecInfo::merge`]): each merged spec
    /// builds its own main package, so its name is a package
    /// this submission provides.
    pub other_names: Vec<String>,
}

/// The line after a case-insensitive tag prefix, with leading
/// whitespace skipped: RPM tag names are case-insensitive and an
/// indented tag still counts — a lowercase or indented `Name:`
/// tag parses as the name; parsing it as no name degrades the
/// rename fallback silently to file-name matching.
fn strip_tag_prefix<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = line.trim_start();
    let head = rest.get(..tag.len())?;
    if !head.eq_ignore_ascii_case(tag) {
        return None;
    }
    Some(&rest[tag.len()..])
}

fn tag_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = strip_tag_prefix(line, tag)?;
    // Whitespace before the colon is the same tag spelling
    // (`Epoch : 2`), as `spec_tag` reads it: reading it as no
    // tag would hide an epoch or release from its judge.
    let rest = rest.trim_start().strip_prefix(':')?;
    Some(rest.trim())
}

/// The value of a spec tag on `line` (`Summary: value`, whitespace
/// allowed before the colon, case insensitive), or None when the
/// line is not that tag. The tag must start the line, like osc's
/// `^Summary` match. The one case-insensitive tag reader: `parse_spec`
/// uses it for the URL read and `parse_spec_meta` for Summary/Url,
/// so the two readers of the same tag agree about the same spec.
/// `parse_spec`'s other reads stay case-sensitive, as the validator
/// requires.
pub(crate) fn spec_tag(line: &str, tag: &str) -> Option<String> {
    let head = line.get(..tag.len())?;
    if !head.eq_ignore_ascii_case(tag) {
        return None;
    }
    let rest = line[tag.len()..].trim_start();
    let value = rest.strip_prefix(':')?;
    Some(value.trim().to_string())
}

/// Whether this (already left-trimmed) line starts the `%changelog`
/// section: the prose after it carries no tags.
fn is_changelog_line(trimmed: &str) -> bool {
    trimmed == "%changelog"
        || trimmed.starts_with("%changelog ")
        || trimmed.starts_with("%changelog\t")
}

/// The first token of a single-token tag value, or empty when
/// the value carries none: a value that is only a comment
/// (`Epoch: # comment`) carries no token, and a trailing
/// comment never reaches the value.
fn single_token_value(value: &str) -> String {
    match value.split_whitespace().next() {
        Some(token) if !token.starts_with('#') => token.to_string(),
        _ => String::new(),
    }
}

/// The remainder of a `Version:` line, if this line is one: leading
/// whitespace is skipped, like rpm tag parsing — an indented tag
/// still counts — the tag name matches case-insensitively, and
/// whitespace before the colon is the same tag (`Version : 2.0`),
/// like every other tag here: the one whitespace-aware reader
/// (`tag_value`) serves all of them, so no tag spelling reads as
/// present for one judge and absent for another.
fn version_line_value(line: &str) -> Option<&str> {
    tag_value(line, "Version")
}

/// Extract the Version field from a spec file: the first token of
/// the first `Version:` line, up to `%changelog` — the prose after
/// it carries no tags, so a `Version:` line inside a changelog
/// entry is not a version. The one extractor for the filing guard
/// and the changelog checks: both read the same value from the
/// same spec, so a spec counts as versioned (or not) the same way
/// on both sides.
///
/// Matches rpm tag parsing on the two points that matter here:
/// leading whitespace before the tag is skipped, and the value is
/// a single token — rpm rejects a multi-token Version: (Tag takes
/// single token only) and any # in the value, so the first token
/// is the version on every spec rpm accepts, and a trailing
/// comment never reaches the comparison.
pub(crate) fn extract_spec_version(spec_text: &str) -> Option<String> {
    for line in spec_text.lines() {
        if is_changelog_line(line.trim_start()) {
            break;
        }
        if let Some(rest) = version_line_value(line)
            && let Some(version) = rest.split_whitespace().next()
        {
            return Some(version.to_string());
        }
    }
    None
}

/// Parse a spec file's text, up to `%changelog`: the prose after
/// it carries no tags.
///
/// The tag reads are case-sensitive, except the URL: a lowercase
/// `name:` / `version:` / `source:` tag is not read, so a spec that
/// only spells its tags lowercase has no name, version, or source
/// here — the validator reads tags the same way, so the two agree.
/// The URL read is case-insensitive (see [`spec_tag`]).
pub fn parse_spec(text: &str) -> SpecInfo {
    let mut info = SpecInfo::default();
    // The `%if` / `%ifarch` / `%ifnarch` / `%ifos` / `%ifnos`
    // nesting depth at the current line: a `Requires:` under a
    // condition is recorded as
    // conditional, but the condition itself is NOT evaluated — that
    // would need RPM macro expansion (`%{defined foo}`,
    // `0%{?suse_version}`), and there is no macro engine in this
    // layer. Consumers check a guarded dep as if the condition
    // held (fail-closed) and name the guard in the refusal, so the
    // filer can tell it from a real miss and allow it.
    let mut if_depth = 0usize;
    for line in text.lines() {
        if info.name.is_none()
            && let Some(value) = tag_value(line, "Name")
            && !value.is_empty()
        {
            info.name = Some(value.to_string());
        }
        if info.version.is_none()
            && let Some(rest) = version_line_value(line)
            && !rest.is_empty()
        {
            info.version_raw = Some(rest.to_string());
            info.version = rest.split_whitespace().next().map(str::to_string);
        }
        if info.epoch.is_none()
            && let Some(value) = tag_value(line, "Epoch")
        {
            info.epoch = Some(single_token_value(value));
        }
        if info.release.is_none()
            && let Some(value) = tag_value(line, "Release")
        {
            info.release = Some(single_token_value(value));
        }
        if info.license.is_none()
            && let Some(value) = tag_value(line, "License")
            && !value.is_empty()
        {
            info.license = Some(value.to_string());
        }
        if info.url.is_none()
            && let Some(value) = spec_tag(line, "URL")
            && !value.is_empty()
        {
            info.url = value.split_whitespace().next().map(str::to_string);
        }
        if info.source0.is_none() {
            if let Some(value) = tag_value(line, "Source0") {
                if !value.is_empty() {
                    info.source0 = value.split_whitespace().next().map(str::to_string);
                }
            } else if let Some(value) = tag_value(line, "Source")
                && !value.is_empty()
            {
                info.source0 = value.split_whitespace().next().map(str::to_string);
            }
        }
        let trimmed = line.trim_start();
        if is_changelog_line(trimmed) {
            // The changelog prose is not spec: a `Requires:` line
            // or a `%if` mention in an entry must not leak into
            // the tag lists, so collection stops here.
            info.has_changelog = true;
            break;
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
            if let Some(sub) = sub
                && !info.subpackages.contains(&sub)
            {
                info.subpackages.push(sub);
            }
        }
        if is_if_line(trimmed) {
            if_depth += 1;
        } else if is_endif_line(trimmed) {
            if_depth = if_depth.saturating_sub(1);
        }
        if let Some(value) = tag_value(line, "Provides") {
            info.provides.push(value.to_string());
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
            info.requires_conditional.push(if_depth > 0);
        }
        if let Some(value) = requires_value(line, "BuildRequires") {
            info.build_requires.push(value.to_string());
        }
    }
    info
}

impl SpecInfo {
    /// Merge another spec's facts into this one: the union of
    /// every spec file one package ships, for the check that
    /// reads a package's hard deps. Tags are first-wins (the
    /// first spec's `Name:` / `Version:` / `License:` stand);
    /// the lists concatenate, `Requires:` with its
    /// `requires_conditional` flags, subpackages deduplicated;
    /// the other spec's own `Name:` joins `other_names`, since
    /// it builds its own main package. Name-macros in the
    /// merged values are NOT re-expanded here: a caller merging
    /// specs with different names pins each spec's `%{name}` /
    /// `%name` with its own name first.
    pub fn merge(&mut self, other: SpecInfo) {
        if self.name.is_none() {
            self.name = other.name.clone();
        }
        if self.version.is_none() {
            self.version = other.version.clone();
            self.version_raw = other.version_raw.clone();
        }
        if self.epoch.is_none() {
            self.epoch = other.epoch.clone();
        }
        if self.release.is_none() {
            self.release = other.release.clone();
        }
        if self.license.is_none() {
            self.license = other.license.clone();
        }
        if self.url.is_none() {
            self.url = other.url.clone();
        }
        if self.source0.is_none() {
            self.source0 = other.source0.clone();
        }
        self.has_changelog |= other.has_changelog;
        self.has_check |= other.has_check;
        for sub in other.subpackages {
            if !self.subpackages.contains(&sub) {
                self.subpackages.push(sub);
            }
        }
        self.sources.extend(other.sources);
        self.patches.extend(other.patches);
        self.requires.extend(other.requires);
        self.requires_conditional.extend(other.requires_conditional);
        self.provides.extend(other.provides);
        self.build_requires.extend(other.build_requires);
        let mut extra: Vec<String> = Vec::new();
        if let Some(name) = other.name
            && self.name.as_deref() != Some(name.as_str())
            && !self.other_names.contains(&name)
        {
            extra.push(name);
        }
        for name in other.other_names {
            if self.name.as_deref() != Some(name.as_str())
                && !self.other_names.contains(&name)
                && !extra.contains(&name)
            {
                extra.push(name);
            }
        }
        self.other_names.extend(extra);
    }
}

/// A conditional-opener line: `%if`, `%ifarch`, `%ifnarch`,
/// `%ifos`, `%ifnos` — the whole set rpm supports. `%else` /
/// `%elif` / `%elifarch` / `%elifos` are mid-block and do not
/// change the depth.
fn is_if_line(trimmed: &str) -> bool {
    trimmed == "%if"
        || trimmed.starts_with("%if ")
        || trimmed.starts_with("%if\t")
        || trimmed == "%ifarch"
        || trimmed.starts_with("%ifarch ")
        || trimmed.starts_with("%ifarch\t")
        || trimmed == "%ifnarch"
        || trimmed.starts_with("%ifnarch ")
        || trimmed.starts_with("%ifnarch\t")
        || trimmed == "%ifos"
        || trimmed.starts_with("%ifos ")
        || trimmed.starts_with("%ifos\t")
        || trimmed == "%ifnos"
        || trimmed.starts_with("%ifnos ")
        || trimmed.starts_with("%ifnos\t")
}

/// A `%endif` line: it closes a conditional block.
fn is_endif_line(trimmed: &str) -> bool {
    trimmed == "%endif" || trimmed.starts_with("%endif ") || trimmed.starts_with("%endif\t")
}

/// `Source0:` / `Patch12:` forms: the tag plus digits, then `:`,
/// whitespace before the colon allowed like every other tag
/// (`Source12 : x` is the same tag, never an absent source).
fn numbered_tag_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = strip_tag_prefix(line, tag)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    let rest = rest[digits.len()..].trim_start().strip_prefix(':')?;
    let value = rest.trim();
    if value.is_empty() { None } else { Some(value) }
}

/// `Requires:` / `BuildRequires:`, with an optional `(qualifier)`,
/// whitespace before the colon allowed like every other tag
/// (`Requires(post) : x` is the same tag, never an absent dep).
fn requires_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = strip_tag_prefix(line, tag)?;
    let rest = if let Some(rest) = rest.strip_prefix('(') {
        let (_, after) = rest.split_once(')')?;
        after
    } else {
        rest
    };
    let rest = rest.trim_start().strip_prefix(':')?;
    let value = rest.trim();
    if value.is_empty() { None } else { Some(value) }
}

/// The subpackage a `%package` line names: `-n <name>` is the full
/// name, a bare argument is `<main>-<arg>`, no argument is the main
/// package itself. Only the `-n` form names a subpackage by flag:
/// `-f <file>` names the file list, so its value is skipped, never
/// read as a name (`%package -f foo.lang devel` is `devel`, not
/// `foo.lang`). `None` when the line carries only flags and no
/// name (a bare `%package` before `Name:` is known).
fn subpackage_name(main: &str, args: &[&str]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if arg == "-n" {
            return args.get(i + 1).map(|name| (*name).to_string());
        }
        if arg == "-f" {
            i += 2;
            continue;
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

/// A small glob: `*` matches any run, `?` one character, and
/// `[...]` one character of a class — `a-z` ranges, `!`/`^`
/// negation, a `\` quoting the next character, a `]` first is a
/// literal member — the bash pathname-expansion shape: an
/// unterminated `[` is a literal `[`.
/// The crate's shared glob: spec `Source:`/`Patch:` values match
/// through it, and the precommit refusal matches a service's `file`
/// parameter against an archive name through it — the service
/// expands the value the same way, so the refusal must too.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    glob_here(&pat, 0, &txt, 0)
}

/// The index just past the `]` closing the `[...]` class starting
/// at `pat[start]`, or `None` when the class never closes — an
/// unterminated `[` is a literal `[`, not a class.
fn class_end(pat: &[char], start: usize) -> Option<usize> {
    let mut i = start + 1;
    if i < pat.len() && (pat[i] == '!' || pat[i] == '^') {
        i += 1;
    }
    // A `]` first is a literal member, not the closer.
    if i < pat.len() && pat[i] == ']' {
        i += 1;
    }
    while i < pat.len() {
        // A `\` quotes the next character: an escaped `]` is a
        // literal member, never the closer.
        if pat[i] == '\\' {
            i += 2;
            continue;
        }
        if pat[i] == ']' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// One member of a `[...]` class at `pat[*i]`, advancing past
/// it: a `\` quotes the next character, so `\-` is a literal `-`
/// and `\]` a literal `]` — never a range operator or the closer.
fn class_member(pat: &[char], i: &mut usize) -> char {
    if pat[*i] == '\\' && *i + 1 < pat.len() {
        *i += 2;
        pat[*i - 1]
    } else {
        let c = pat[*i];
        *i += 1;
        c
    }
}

/// Whether `c` is a member of the `[...]` class spanning
/// `pat[start..end]` (`end` is the index just past the closing
/// `]`): ranges, `!`/`^` negation, a `-` at either end literal.
fn class_matches(pat: &[char], start: usize, end: usize, c: char) -> bool {
    let mut i = start + 1;
    let negated = if i < end && (pat[i] == '!' || pat[i] == '^') {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    while i < end - 1 {
        // A `]` first is a literal member; past that point a `]`
        // would have closed the class, so none appears here.
        let lo = class_member(pat, &mut i);
        if i < end - 1 && pat[i] == '-' && i + 1 < end - 1 {
            // `x-y`: a range, the closer excluded as the high end.
            i += 1;
            let hi = class_member(pat, &mut i);
            if lo <= c && c <= hi {
                matched = true;
            }
        } else if lo == c {
            matched = true;
        }
    }
    matched != negated
}

/// How many pattern characters the text character `c` consumes at
/// `pi`: 1 for a literal or `?`, the class span for a matching
/// `[...]`, 0 when the pattern at `pi` does not match `c`. A `*`
/// never matches here — it falls through to the star branch — and
/// an unterminated `[` is a literal `[`.
fn single_match_len(pat: &[char], pi: usize, c: char) -> usize {
    // A `\` quotes the next pattern character: `\*` is a literal
    // `*`, `\[` a literal `[` — never a wildcard or a class.
    if pat[pi] == '\\' && pi + 1 < pat.len() {
        return if pat[pi + 1] == c { 2 } else { 0 };
    }
    // A terminated `[...]` class is tried before the literal: a
    // literal `[` only ever matches an unterminated `[`.
    if pat[pi] == '[' {
        if let Some(end) = class_end(pat, pi) {
            if class_matches(pat, pi, end, c) {
                return end - pi;
            }
            return 0;
        }
        // Unterminated `[`: literal.
        if c == '[' {
            return 1;
        }
        return 0;
    }
    if pat[pi] == '?' || (pat[pi] != '*' && pat[pi] == c) {
        return 1;
    }
    0
}

/// Iterative `*`/`?`/`[...]` glob, linear in the text per star: the
/// recursive version backtracked over every split per `*`
/// (exponential worst case).
fn glob_here(pat: &[char], mut pi: usize, txt: &[char], mut ti: usize) -> bool {
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;
    while ti < txt.len() {
        if pi < pat.len() {
            // One text character against the pattern at `pi`: a
            // literal, `?`, or a `[...]` class consumes its span;
            // a `*` falls through to the star branch below.
            let step = single_match_len(pat, pi, txt[ti]);
            if step > 0 {
                pi += step;
                ti += 1;
                continue;
            }
        }
        if pi < pat.len() && pat[pi] == '*' {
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

/// The basename of a `Source:` value, without any `?query` or
/// `#fragment`: a URL query or fragment is metadata, not part of
/// the file name — `foo-2.0.tar.gz?download=1#frag` names the
/// same file as `foo-2.0.tar.gz`. A `#/` rename keeps its renamed
/// basename: the last segment after the final `/` is the renamed
/// file.
fn url_basename(value: &str) -> &str {
    // A fragment starting with `/` names a renamed file: the last
    // segment of the fragment is the basename. Any other fragment
    // or query is metadata, so it is stripped before the last
    // segment is taken — a `#sha256=ab/cd` fragment must not leak
    // its trailing segment as the basename.
    if let Some(fragment) = value.split('#').nth(1)
        && let Some(renamed) = fragment.strip_prefix('/')
    {
        return renamed.rsplit('/').next().unwrap_or(renamed);
    }
    let base = value.split('#').next().unwrap_or(value);
    let base = base.split('?').next().unwrap_or(base);
    base.rsplit('/').next().unwrap_or(base)
}

/// A `Source:`/`Patch:` value as a glob: macros become `*` —
/// `%{...}` and bare `%name` alike — `%%` is a literal `%`, and only
/// the basename is matched (values are usually bare filenames,
/// sometimes a URL). The bare/`%%` normalization is the same one the
/// expanded matcher uses ([`expand_known_macros`] with nothing
/// pinned), so the two agree on the same entry/file pair and differ
/// only in the pinning: the expanded matcher expands `%{name}`/
/// `%{version}` to the spec's values, this one wildcards them.
pub(crate) fn source_value_matches(value: &str, file: &str) -> bool {
    let base = url_basename(value);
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
/// every other macro for the glob to wildcard: pinning catches
/// version drift. A macro name runs to the first character that
/// cannot be part of one, so `%name_suffix` is one unknown macro,
/// never `%name` plus a suffix.
/// A `%` followed by two hex digits starting with a digit is a
/// percent-escape (`%40`, `%3A`, `%2F`), not a macro, and stays
/// literal: the escape's first digit can never start a macro name
/// the expander knows, while a letter-first pair (`%ab`) stays a
/// bare macro, as before. Without this the expander eats the escape
/// and hands the check layer a value whose `@` is gone, so the
/// credential sanitizer cannot see the userinfo and the credential
/// echoes in the report.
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
            // A percent-escape is URL data, not a macro (see the
            // doc comment above): emit it literally and move past
            // it, so `%40example` stays `%40example` instead of
            // becoming `*example`.
            let bytes = after.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_digit() && bytes[1].is_ascii_hexdigit() {
                out.push('%');
                out.push_str(&after[..2]);
                rest = &after[2..];
                continue;
            }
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

/// Expand `%{name}`/`%{version}` (braced or bare) in a `Source:`/
/// `Patch:` value to the spec's own tags: the expanded value, for
/// download or display. A literal `%%` comes back as `%`. Unknown
/// macros stay as `%{...}` (braced) or `*` (bare), so a value that
/// still carries either after expansion cannot be downloaded as-is.
pub(crate) fn expand_source_value(
    value: &str,
    name: Option<&str>,
    version: Option<&str>,
) -> String {
    expand_known_macros(value, name, version).replace(ESCAPED_PERCENT, "%")
}

/// Whether a `Source:`/`Patch:` value still carries a macro the spec
/// cannot resolve after expansion: an escaped `%%{...}` is a literal
/// `%{...}`, not an unresolved macro, so the check runs on the
/// expansion before the escaped percent is restored.
pub(crate) fn has_unresolved_macro(value: &str, name: Option<&str>, version: Option<&str>) -> bool {
    let expanded = expand_known_macros(value, name, version);
    expanded.contains("%{") || expanded.contains('*')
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

/// The tarball suffixes a source directory may carry: a plain
/// `.tar` and the compressed forms, including the short spellings.
/// The `check source-files` probe shares this list: a buildtime
/// service generates any of these from a committed `.obscpio`, so
/// a `Source:`/`Patch:` naming one resolves against the archive.
pub(crate) const TARBALL_SUFFIXES: &[&str] = &[
    ".tar",
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".tar.lz",
    ".tar.lzma",
    ".tar.z",
    ".tgz",
    ".tbz",
    ".tbz2",
    ".tlz",
    ".txz",
    ".taz",
    ".tzst",
];

/// Whether a `Source:`/`Patch:` entry resolves to a committed
/// `.obscpio` archive instead of a committed file: with `obs_scm` in
/// `disabled` mode plus `tar`/`recompress` in `buildtime` mode, the
/// tarball the entry names is generated from the committed archive
/// during the build and never committed (OBS user guide §16.1.1), so
/// the entry's stem is matched against the archive's stem under the
/// same macro rules — the version pin still applies, so a drifted
/// archive does not resolve. The generated tarball carries one of
/// the shared [`TARBALL_SUFFIXES`], so every suffix a buildtime
/// service can produce resolves. The archive resolves only when the
/// package carries a `_service` file: without a service definition
/// a committed `.obscpio` names no generated tarball, and a bare
/// stem match would let a spoofed archive stand in for one.
pub(crate) fn resolves_via_obscpio(
    value: &str,
    name: Option<&str>,
    version: Option<&str>,
    files: &[String],
) -> bool {
    if !files.iter().any(|file| file == "_service") {
        return false;
    }
    let base = url_basename(value);
    let Some(suffix) = TARBALL_SUFFIXES
        .iter()
        .find(|suffix| has_suffix_ci(base, suffix))
    else {
        return false;
    };
    let stem = &base[..base.len() - suffix.len()];
    let probe = format!("{stem}.obscpio");
    files
        .iter()
        .filter(|file| file.ends_with(".obscpio"))
        .any(|file| source_value_matches_expanded(&probe, file, name, version))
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
        assert_eq!(info.requires_conditional, [false]);
        assert_eq!(info.provides, Vec::<String>::new());
        assert_eq!(info.subpackages, ["foo-doc", "foo-devel"]);
    }

    #[test]
    fn parse_spec_version_reads_the_first_token_and_keeps_the_raw_line() {
        // One extractor for filing and changelog: an indented tag
        // counts, a trailing comment never reaches the version, and
        // a `Version:` inside `%changelog` prose is not a version.
        // The raw remainder stays on the record for the version-tag
        // rule, which flags a multi-token line rpm would reject.
        let info = parse_spec("Name: foo\n  Version: 1.2.3 # trailing comment\n");
        assert_eq!(info.version.as_deref(), Some("1.2.3"));
        assert_eq!(
            info.version_raw.as_deref(),
            Some("1.2.3 # trailing comment")
        );
        let info = parse_spec("Name: foo\nVersion: 1.0\n%changelog\n- Update to Version: 9.9\n");
        assert_eq!(info.version.as_deref(), Some("1.0"));
        let info = parse_spec("Name: foo\n%changelog\n- Version: 9.9\n");
        assert_eq!(info.version, None);
        assert_eq!(info.version_raw, None);
    }

    #[test]
    fn parse_spec_reads_epoch_and_release_first_token() {
        let info = parse_spec(
            "Name: foo\nEpoch: 2\nVersion: 1.0\nRelease: 0%{?dist} # comment\nEpoch: 9\nRelease: 9\n%changelog\n- Epoch: 7\n",
        );
        assert_eq!(info.epoch.as_deref(), Some("2"));
        assert_eq!(info.release.as_deref(), Some("0%{?dist}"));
        // Absent tags are None; present-but-empty tags are
        // Some("") — the judge refuses the second, reads the
        // first as no epoch/release named.
        let info = parse_spec("Name: foo\nVersion: 1.0\n");
        assert_eq!(info.epoch, None);
        assert_eq!(info.release, None);
        let info = parse_spec("Name: foo\nEpoch:\nVersion: 1.0\nRelease: # comment\n");
        assert_eq!(info.epoch.as_deref(), Some(""));
        assert_eq!(info.release.as_deref(), Some(""));
        // A macro epoch stays spelled as written for the judge
        // to refuse; it is never expanded or guessed here.
        let info = parse_spec("Name: foo\nEpoch: %{epoch}\nVersion: 1.0\n");
        assert_eq!(info.epoch.as_deref(), Some("%{epoch}"));
        // Whitespace before the colon is the same tag: an
        // `Epoch :` / `Version :` / `Release :` spelling reads,
        // never as an absent epoch, version, or release — all
        // three EVR tags together, as `rpmspec -q` reads them.
        let info = parse_spec("Name: foo\nEpoch : 2\nVersion : 1.0\nRelease\t: 5\n");
        assert_eq!(info.epoch.as_deref(), Some("2"));
        assert_eq!(info.version.as_deref(), Some("1.0"));
        assert_eq!(info.release.as_deref(), Some("5"));
        assert_eq!(
            extract_spec_version("Version : 1.0\n").as_deref(),
            Some("1.0")
        );
        // The numbered and dep tags read the same spelling: a
        // spaced colon hides no source, patch, or dep from its
        // judge, and `Source0 :` sets source0 and sources alike.
        let info = parse_spec(
            "Name: foo\nSource0 : foo-1.0.tar.gz\nSource12 : extra.tar.gz\nPatch0 : fix.patch\nRequires : bar\nRequires(post) : baz\nBuildRequires : gcc\n",
        );
        assert_eq!(info.source0.as_deref(), Some("foo-1.0.tar.gz"));
        assert_eq!(info.sources, ["foo-1.0.tar.gz", "extra.tar.gz"]);
        assert_eq!(info.patches, ["fix.patch"]);
        assert_eq!(info.requires, ["bar", "baz"]);
        assert_eq!(info.build_requires, ["gcc"]);
    }

    #[test]
    fn parse_spec_reads_url_and_the_primary_source() {
        // The upstream-detection read comes from the shared parser
        // now: first occurrence, up to `%changelog`, first token
        // for the single-token URL and source.
        let info = parse_spec(
            "Name: foo\nURL: https://example.com/foo # home\nSource0: foo-1.0.zip\nSource: foo-1.0.tar.gz\n",
        );
        assert_eq!(info.url.as_deref(), Some("https://example.com/foo"));
        assert_eq!(info.source0.as_deref(), Some("foo-1.0.zip"));
        // No Source0: the bare Source: is the primary source, and
        // the first Source-ish line wins either way.
        let info = parse_spec("Name: foo\nSource: foo-1.0.tar.gz\nSource0: foo-1.0.zip\n");
        assert_eq!(info.source0.as_deref(), Some("foo-1.0.tar.gz"));
        // `Url:` is a real spelling in specs: rpm and osc read
        // tags case-insensitively, so the URL read does too.
        let info = parse_spec("Name: foo\nUrl: https://example.com/foo\n");
        assert_eq!(info.url.as_deref(), Some("https://example.com/foo"));
        // A space before the colon is a real spelling too: the
        // case-insensitive read is whitespace-tolerant, like osc.
        let info = parse_spec("Name: foo\nUrl : https://example.com/foo\n");
        assert_eq!(info.url.as_deref(), Some("https://example.com/foo"));
        // A tag inside `%changelog` prose is not a tag.
        let info =
            parse_spec("Name: foo\n%changelog\n- Update to 2.0\n- URL: https://example.com/evil\n");
        assert_eq!(info.url, None);
    }

    #[test]
    fn parse_spec_reads_lowercase_tags_including_url() {
        // Tag reads are case-insensitive, like rpm and osc: a
        // lowercase `name:` / `version:` / `source:` tag reads the
        // same as the capitalised spelling, and so does the URL.
        let info = parse_spec(
            "name: foo\nversion: 2.0\nlicense: GPL-3.0-only\nsource0: foo-1.0.tar.gz\nurl: https://example.com/foo\n",
        );
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.version.as_deref(), Some("2.0"));
        assert_eq!(info.license.as_deref(), Some("GPL-3.0-only"));
        assert_eq!(info.source0.as_deref(), Some("foo-1.0.tar.gz"));
        assert_eq!(info.sources, ["foo-1.0.tar.gz"]);
        assert_eq!(info.url.as_deref(), Some("https://example.com/foo"));
    }

    #[test]
    fn parse_spec_records_provides_and_conditional_requires() {
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\nProvides: foo-bar = 2.0\nRequires: plain\n%if %{defined sle_version}\nRequires: guarded, also-guarded\n%endif\nRequires: plain-again\n",
        );
        assert_eq!(info.provides, ["foo-bar = 2.0"]);
        assert_eq!(
            info.requires,
            ["plain", "guarded, also-guarded", "plain-again"]
        );
        assert_eq!(info.requires_conditional, [false, true, false]);
    }

    #[test]
    fn parse_spec_marks_every_if_variant_requires_conditional() {
        // Every conditional opener rpm supports marks the
        // `Requires:` under it — `%if`, `%ifarch`, `%ifnarch`,
        // `%ifos`, `%ifnos` — while `%elif`, `%elifarch`,
        // `%elifos` and `%else` are mid-block and change nothing:
        // the dep after one is still guarded, and the dep after
        // `%endif` is plain again.
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\n%if 0%{?suse_version}\nRequires: if-guarded\n%elif 0%{?sle_version}\nRequires: elif-guarded\n%endif\n%ifarch x86_64\nRequires: arch-guarded\n%elifarch aarch64\nRequires: elifarch-guarded\n%endif\n%ifnarch ppc64\nRequires: narch-guarded\n%endif\n%ifos linux\nRequires: os-guarded\n%elifos darwin\nRequires: elifos-guarded\n%else\nRequires: else-guarded\n%endif\n%ifnos windows\nRequires: nos-guarded\n%endif\nRequires: plain\n",
        );
        assert_eq!(
            info.requires,
            [
                "if-guarded",
                "elif-guarded",
                "arch-guarded",
                "elifarch-guarded",
                "narch-guarded",
                "os-guarded",
                "elifos-guarded",
                "else-guarded",
                "nos-guarded",
                "plain",
            ]
        );
        assert_eq!(
            info.requires_conditional,
            [true, true, true, true, true, true, true, true, true, false]
        );
    }

    #[test]
    fn parse_spec_without_a_changelog_reports_it() {
        let info = parse_spec("Name: foo\nVersion: 1.0\n");
        assert!(!info.has_changelog);
        assert_eq!(info.subpackages, Vec::<String>::new());
    }

    #[test]
    fn subpackage_name_skips_file_flag_value() {
        // `%package -f foo.lang devel` names `devel`: the file list
        // is `-f`'s value, never the subpackage name — and with no
        // name at all the line names the main package.
        let info = parse_spec("Name: foo\n%package -f foo.lang devel\nSummary: devel\n");
        assert_eq!(info.subpackages, ["foo-devel"]);
        let info = parse_spec("Name: foo\n%package -f foo.lang\nSummary: main\n");
        assert_eq!(info.subpackages, ["foo"]);
        let info = parse_spec("Name: foo\n%package -n foo-doc\nSummary: docs\n");
        assert_eq!(info.subpackages, ["foo-doc"]);
    }

    #[test]
    fn parse_spec_stops_collecting_at_the_changelog() {
        // Changelog prose mentioning spec tags must not leak into
        // the gate's classification: a `Requires:` line, a `%if`
        // mention, a `Source:` line and a `%package` line in an
        // entry are prose, not dependencies or subpackages.
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%changelog\n* Wed May 27 2026 Jane <jane@example.com>\n- Update to 2.0\n  Requires: phantom\n  %if 0%{?suse_version}\n  Source: ghost.tar.gz\n  %package -n foo-ghost\n",
        );
        assert!(info.has_changelog);
        assert_eq!(info.sources, ["foo-2.0.tar.gz"]);
        assert!(info.requires.is_empty());
        assert!(info.build_requires.is_empty());
        assert!(info.subpackages.is_empty());
    }

    #[test]
    fn parse_spec_collects_entries_inside_conditionals() {
        // The check has no conditional evaluation: a Source: or
        // Patch: inside any %if variant still names a file the
        // package must carry, so every variant collects.
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\n%if 0%{?suse_version} >= 1500\nSource0: new.tar.gz\n%else\nSource0: old.tar.gz\n%endif\n%ifarch x86_64\nPatch0: x86.patch\n%endif\n%ifnarch ppc64\nRequires: ppc-only\n%endif\n",
        );
        assert_eq!(info.sources, ["new.tar.gz", "old.tar.gz"]);
        assert_eq!(info.patches, ["x86.patch"]);
        assert_eq!(info.requires, ["ppc-only"]);
    }

    #[test]
    fn spec_info_merge_unions_specs() {
        // Two specs of one package: the first spec's tags stand,
        // the lists concatenate, and the second spec's own name
        // joins other_names — it builds its own main package.
        let mut base = parse_spec(
            "Name: foo\nVersion: 2.0\nRequires: bar\n%package -n foo-lang\nSummary: lang\n",
        );
        let other = parse_spec(
            "Name: foo-doc\nVersion: 2.0\nRequires: baz\nRequires: bar\n%package -n foo-doc-data\nSummary: data\n",
        );
        base.merge(other);
        assert_eq!(base.name.as_deref(), Some("foo"));
        assert_eq!(base.version.as_deref(), Some("2.0"));
        assert_eq!(base.requires, ["bar", "baz", "bar"]);
        assert_eq!(base.requires_conditional, [false, false, false]);
        assert_eq!(base.subpackages, ["foo-lang", "foo-doc-data"]);
        assert_eq!(base.other_names, ["foo-doc"]);
        // Merging a spec with the same name adds no other name,
        // and the first spec's version stands.
        let mut same = parse_spec("Name: foo\nVersion: 2.0\nRequires: qux\n");
        let other_same = parse_spec("Name: foo\nVersion: 3.0\nRequires: quux\n");
        same.merge(other_same);
        assert_eq!(same.name.as_deref(), Some("foo"));
        assert_eq!(same.version.as_deref(), Some("2.0"));
        assert_eq!(same.requires, ["qux", "quux"]);
        assert!(same.other_names.is_empty());
    }

    #[test]
    fn resolves_via_obscpio_matches_the_tarball_suffix_case_insensitively() {
        let files = vec!["_service".to_string(), "foo-2.0.obscpio".to_string()];
        assert!(resolves_via_obscpio(
            "https://example.com/foo-2.0.TAR.GZ",
            Some("foo"),
            Some("2.0"),
            &files
        ));
        assert!(resolves_via_obscpio(
            "https://example.com/foo-2.0.tar.gz",
            Some("foo"),
            Some("2.0"),
            &files
        ));
    }

    #[test]
    fn parse_spec_reads_lowercase_and_indented_tags() {
        // RPM tag names are case-insensitive and an indented tag
        // still counts: a lowercase `name:` parses as the name;
        // parsing it as no name degrades the rename fallback
        // silently to file-name matching.
        let info = parse_spec(
            "name: foo\n  Version: 2.0\nlicense: GPL-3.0-only\nsource0: foo-2.0.tar.gz\npatch0: fix.patch\nrequires: bar\nbuildrequires: pkgconfig\n%changelog\n",
        );
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.version.as_deref(), Some("2.0"));
        assert_eq!(info.license.as_deref(), Some("GPL-3.0-only"));
        assert_eq!(info.sources, ["foo-2.0.tar.gz"]);
        assert_eq!(info.patches, ["fix.patch"]);
        assert_eq!(info.requires, ["bar"]);
        assert_eq!(info.build_requires, ["pkgconfig"]);
        let indented = parse_spec("  Name: bar\nVersion: 1.0\n");
        assert_eq!(indented.name.as_deref(), Some("bar"));
    }

    #[test]
    fn source_value_matches_ignores_a_url_query_and_fragment() {
        assert!(source_value_matches(
            "https://example.com/foo-2.0.tar.gz?download=1#frag",
            "foo-2.0.tar.gz"
        ));
        assert!(source_value_matches(
            "https://example.com/foo-2.0.tar.gz#frag",
            "foo-2.0.tar.gz"
        ));
        assert!(!source_value_matches(
            "https://example.com/foo-2.0.tar.gz?download=1",
            "foo-2.1.tar.gz"
        ));
        // A `#/` rename keeps its renamed basename.
        assert!(source_value_matches(
            "https://example.com/foo-2.0.tar.gz#/bar-2.0.tar.gz",
            "bar-2.0.tar.gz"
        ));
        // A fragment carrying a `/` that is not a rename keeps the
        // pre-fragment basename, never the fragment's last segment.
        assert!(source_value_matches(
            "https://example.com/foo-2.0.tar.gz#sha256=ab/cd",
            "foo-2.0.tar.gz"
        ));
        assert!(!source_value_matches(
            "https://example.com/foo-2.0.tar.gz#sha256=ab/cd",
            "cd"
        ));
        // A query carrying a `/` likewise never leaks its segment.
        assert!(source_value_matches(
            "https://example.com/foo-2.0.tar.gz?download=ab/cd",
            "foo-2.0.tar.gz"
        ));
    }

    #[test]
    fn resolves_via_obscpio_ignores_a_url_query_and_fragment() {
        let files = vec!["_service".to_string(), "foo-2.0.obscpio".to_string()];
        assert!(resolves_via_obscpio(
            "https://example.com/foo-2.0.tar.gz?download=1#frag",
            Some("foo"),
            Some("2.0"),
            &files
        ));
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
        // `foo-%{version}.tar.gz` — never `foo-%2.0.tar.gz`, which
        // the plain glob over-matches (`foo-%*.tar.gz`).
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
    fn glob_matches_character_classes() {
        // A `[...]` class matches one character of the class: a
        // range, a listed character, or — with `!` — anything but.
        assert!(glob_match("foo-[0-9].obscpio", "foo-1.obscpio"));
        assert!(!glob_match("foo-[0-9].obscpio", "foo-x.obscpio"));
        assert!(glob_match("foo-[ab].obscpio", "foo-b.obscpio"));
        assert!(!glob_match("foo-[ab].obscpio", "foo-c.obscpio"));
        assert!(glob_match("foo-[!0-9].obscpio", "foo-x.obscpio"));
        assert!(!glob_match("foo-[!0-9].obscpio", "foo-1.obscpio"));
        // A `]` first is a literal member, not the closer.
        assert!(glob_match("foo-[]a].obscpio", "foo-].obscpio"));
        assert!(glob_match("foo-[]a].obscpio", "foo-a.obscpio"));
        assert!(!glob_match("foo-[]a].obscpio", "foo-b.obscpio"));
        // A `-` at either end is literal, not a range.
        assert!(glob_match("foo-[a-].obscpio", "foo--.obscpio"));
        assert!(!glob_match("foo-[a-].obscpio", "foo-b.obscpio"));
        // An unterminated `[` is a literal `[`.
        assert!(glob_match("foo-[.obscpio", "foo-[.obscpio"));
        assert!(!glob_match("foo-[.obscpio", "foo-1.obscpio"));
        // `*` inside a class is a literal member, not a wildcard.
        assert!(glob_match("foo-[*].obscpio", "foo-*.obscpio"));
        assert!(!glob_match("foo-[*].obscpio", "foo-1.obscpio"));
        // `^` negates like `!` (bash 5.2).
        assert!(glob_match("foo-[^0-9].obscpio", "foo-x.obscpio"));
        assert!(!glob_match("foo-[^0-9].obscpio", "foo-1.obscpio"));
        // A `\` quotes the next character: `\*` is a literal `*`,
        // `\-` a literal `-` inside a class, `\]` a literal `]`.
        assert!(glob_match("foo-\\*.obscpio", "foo-*.obscpio"));
        assert!(!glob_match("foo-\\*.obscpio", "foo-1.obscpio"));
        assert!(glob_match("foo-[a\\-z].obscpio", "foo--.obscpio"));
        assert!(!glob_match("foo-[a\\-z].obscpio", "foo-b.obscpio"));
        assert!(glob_match("foo-[\\]].obscpio", "foo-].obscpio"));
        // A terminated `[...]` class is never a literal: `[ab]`
        // matches one `a` or `b`, not the text `[ab]`.
        assert!(!glob_match("[ab]", "[ab]"));
        assert!(glob_match("[ab]", "a"));
        assert!(!glob_match("foo-[0-9].obscpio", "foo-[0-9].obscpio"));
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
    fn expand_source_value_pins_name_and_version_and_restores_escaped_percent() {
        assert_eq!(
            expand_source_value(
                "https://example.com/%{name}-%{version}.tar.gz",
                Some("foo"),
                Some("2.0")
            ),
            "https://example.com/foo-2.0.tar.gz"
        );
        assert_eq!(
            expand_source_value(
                "https://example.com/foo-%%{version}.tar.gz",
                Some("foo"),
                Some("2.0")
            ),
            "https://example.com/foo-%{version}.tar.gz"
        );
        // An unknown macro stays, so the caller can tell the value
        // cannot be downloaded as-is.
        assert_eq!(
            expand_source_value(
                "https://example.com/%{name}-%{upstream}.tar.gz",
                Some("foo"),
                Some("2.0")
            ),
            "https://example.com/foo-%{upstream}.tar.gz"
        );
    }

    #[test]
    fn expand_source_value_keeps_percent_escapes_literal() {
        // A percent-escape is URL data, not a macro: `%40` is the
        // `@` of a credentialed authority, and eating it hands the
        // check layer a value whose `@` is gone, so the credential
        // sanitizer cannot see the userinfo (plusky CR on #1255,
        // OCR probe). Digit-first pairs cover the escapes that
        // matter in a URL; a letter-first pair stays a bare macro.
        assert_eq!(
            expand_source_value("https://user:MARKER%40example.org", None, None),
            "https://user:MARKER%40example.org"
        );
        assert_eq!(
            expand_source_value("https://example.org/foo%20bar-%3A.tar.gz", None, None),
            "https://example.org/foo%20bar-%3A.tar.gz"
        );
        assert_eq!(
            expand_source_value("https://example.org/foo%2Fbar.tar.gz", None, None),
            "https://example.org/foo%2Fbar.tar.gz"
        );
        // ...and a percent-encoded value is resolvable, not an
        // unresolved macro: it can be downloaded as-is.
        assert!(!has_unresolved_macro(
            "https://user:MARKER%40example.org",
            None,
            None
        ));
        // A letter-first pair is still a bare macro, and a
        // digit-first non-hex pair is still one too.
        assert_eq!(
            expand_source_value("https://example.org/%ab.tar.gz", None, None),
            "https://example.org/*.tar.gz"
        );
        assert_eq!(
            expand_source_value("https://example.org/%4g.tar.gz", None, None),
            "https://example.org/*.tar.gz"
        );
        // Known macros still expand around an escape.
        assert_eq!(
            expand_source_value(
                "https://example.org/%{name}-%version%40x.tar.gz",
                Some("foo"),
                Some("2.0")
            ),
            "https://example.org/foo-2.0%40x.tar.gz"
        );
    }

    #[test]
    fn has_unresolved_macro_ignores_an_escaped_macro() {
        // An escaped `%%{version}` is a literal `%{version}` in the
        // file name, not a macro the spec failed to resolve.
        assert!(!has_unresolved_macro(
            "https://example.com/foo-%%{version}.tar.gz",
            Some("foo"),
            Some("2.0")
        ));
        assert!(has_unresolved_macro(
            "https://example.com/%{upstream}.tar.gz",
            Some("foo"),
            Some("2.0")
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
