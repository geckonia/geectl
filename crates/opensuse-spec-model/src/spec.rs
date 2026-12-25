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
    /// Every `URL:` value in a tag preamble, first token only,
    /// in order: the main package's and each subpackage's. The
    /// http warning reads all of them; `url` keeps the first
    /// for the upstream-detection read.
    pub urls: Vec<String>,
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
    /// `Source:` values and `%sourcelist` entries, in order.
    pub sources: Vec<String>,
    /// `Patch:` values and `%patchlist` entries, in order.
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

/// The value after a tag's colon: whitespace before the colon is
/// a valid spelling (`Name : foo`), so every tag reader trims
/// before it through this one helper and the readers cannot
/// disagree about the same spec.
#[doc(hidden)]
pub fn colon_value(rest: &str) -> Option<&str> {
    rest.trim_start().strip_prefix(':').map(str::trim)
}

fn tag_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    // A value that is only a comment (`Name: # foo`) names
    // nothing: the leading `#` token is a comment, the same
    // rule `single_token_value` and `requires_value` read by.
    // Normalising here, in the one tag reader, keeps every
    // caller — `parse_spec`, `extract_spec_version`, the OBS
    // meta reader — agreeing that the tag is present-but-empty.
    // A `#` inside a value (`https://example.com/#frag`,
    // `Summary: C# tools`) is value text and stays.
    match colon_value(strip_tag_prefix(line, tag)?) {
        Some(value) if value.starts_with('#') => Some(""),
        other => other,
    }
}

/// The value of a spec tag on `line` (`Summary: value`, leading
/// whitespace and whitespace before the colon allowed, case
/// insensitive like every tag read here), or None when the line
/// is not that tag. A qualified spelling (`Summary(fr):`) is
/// not the unqualified tag and reads as None here;
/// [`parse_tag_line`] is the reader that carries qualifiers.
/// `parse_spec_meta` reads Summary/Url through it, so its tag
/// read agrees with `parse_spec` about the same spec, indented
/// spellings included.
pub fn spec_tag(line: &str, tag: &str) -> Option<String> {
    tag_value(line, tag).map(str::to_string)
}

/// Whether this (already left-trimmed) line starts the
/// `%changelog` section, in any case rpm accepts
/// (`%CHANGELOG`): the prose after it carries no tags. The
/// canonical section classification decides, so a suffixed
/// token (`%changelog-foo`) starts nothing.
fn is_changelog_line(trimmed: &str) -> bool {
    spec_section_name(trimmed.split_whitespace().next().unwrap_or_default()) == Some("changelog")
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
pub fn extract_spec_version(spec_text: &str) -> Option<String> {
    // Tags live in a preamble: a `Version:` in `%description`
    // prose or a comment is not the version, the same section
    // rule `parse_spec` reads tags by.
    let mut in_preamble = true;
    let mut coverage = MacroCoverage::default();
    for line in spec_text.lines() {
        // A line inside a suppressing macro body opened on
        // an earlier line is macro text: a `%changelog` or
        // `%package` spelled there mutates no section
        // state. A generator body line is spec text and
        // reads normally.
        let covered = coverage.covered();
        coverage.observe(line);
        if covered {
            continue;
        }
        let trimmed = line.trim_start();
        if is_changelog_line(trimmed) {
            break;
        }
        let directive = trimmed.split_whitespace().next().unwrap_or_default();
        if let Some(section) = spec_section_name(directive) {
            in_preamble = section == "package";
            continue;
        }
        if !in_preamble || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = version_line_value(line) {
            // The first `Version:` line is the version the spec
            // carries: an empty or comment-only first tag reads
            // as no version, and a later real tag does not hide
            // it — the empty-first rule `parse_spec` reads by.
            return rest.split_whitespace().next().map(str::to_string);
        }
    }
    None
}

/// Parse a spec file's text, up to `%changelog`: the prose after
/// it carries no tags.
///
/// The tag reads are case-insensitive and allow whitespace
/// before the colon, like rpm: a lowercase `name:` or a
/// `Name :` tag reads the same as `Name:` — the validator reads
/// tags the same way, so the two agree.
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
    // The `%sourcelist` / `%patchlist` section being read, when
    // one is open: its lines name source/patch files one per
    // line, the list form of the `Source:` / `Patch:` tags.
    let mut list_section: Option<&str> = None;
    // Tags live in a preamble — the initial one and each
    // `%package` subpackage preamble. A tag-shaped line in
    // `%description` prose, a script section, or a comment is
    // not a tag: prose `Name:` satisfies no missing tag, a
    // commented `BuildRequires:` demands nothing, and a prose
    // `Patch0:` references no file.
    let mut in_preamble = true;
    // An empty first `Name:`/`Version:`/`License:` is the tag
    // the spec carries: it reads as missing, and a later real
    // tag does not hide it.
    let mut seen_name = false;
    let mut seen_version = false;
    let mut seen_license = false;
    let mut coverage = MacroCoverage::default();
    for line in text.lines() {
        // A line inside a suppressing macro body opened on
        // an earlier line is macro text: a `%changelog`,
        // `%package` or `%endif` spelled there mutates no
        // section or conditional state, and a tag spelled
        // there records nothing. A generator body line is
        // spec text: the `%package`, tag or list entry it
        // spells records like any other line. The same
        // coverage `scan_spec_lines` reports as
        // `macro_depth`, so the two cannot disagree about
        // where a body ends or which kind it is.
        let covered = coverage.covered();
        let punctuation = coverage.span_punctuation(line);
        coverage.observe(line);
        if covered {
            continue;
        }
        let trimmed = line.trim_start();
        let directive = trimmed.split_whitespace().next().unwrap_or_default();
        if is_changelog_line(trimmed) {
            // The changelog prose is not spec: a `Requires:` line
            // or a `%if` mention in an entry must not leak into
            // the tag lists, so collection stops here.
            info.has_changelog = true;
            break;
        }
        // Conditional directives are tracked once, across
        // preambles, lists, and section bodies alike: rpm
        // evaluates them before section parsing, so a `%if`
        // around a subpackage can close after its
        // `%description` text and the `%endif` there still
        // closes the block for the next subpackage.
        if is_if_line(trimmed) {
            if_depth += 1;
        } else if is_endif_line(trimmed) {
            if_depth = if_depth.saturating_sub(1);
        }
        if let Some(section) = spec_section_name(directive) {
            list_section = match section {
                "sourcelist" => Some("Source"),
                "patchlist" => Some("Patch"),
                _ => None,
            };
            in_preamble = section == "package";
            if section == "check" {
                info.has_check = true;
            }
            if section == "package" {
                let args: Vec<&str> = trimmed.split_whitespace().skip(1).collect();
                let main = info.name.clone().unwrap_or_default();
                let sub = subpackage_name(&main, &args);
                if let Some(sub) = sub
                    && !info.subpackages.contains(&sub)
                {
                    info.subpackages.push(sub);
                }
            }
            continue;
        }
        if let Some(kind) = list_section
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !punctuation
        {
            // Conditional and macro directives inside a list are
            // directives, not entries: rpm evaluates them before
            // section parsing, so the entries under a condition
            // still count and no file named `%if` is demanded.
            if is_conditional_directive(directive) {
                continue;
            }
            if is_parser_directive(directive) {
                continue;
            }
            let value = directive.to_string();
            if kind == "Source" {
                info.sources.push(value);
            } else {
                info.patches.push(value);
            }
            continue;
        }
        if !in_preamble || trimmed.starts_with('#') || directive == "%dnl" {
            continue;
        }
        if !seen_name && let Some(value) = tag_value(line, "Name") {
            seen_name = true;
            if !value.is_empty() {
                info.name = Some(value.to_string());
            }
        }
        if !seen_version && let Some(rest) = version_line_value(line) {
            seen_version = true;
            if !rest.is_empty() {
                info.version_raw = Some(rest.to_string());
                info.version = rest.split_whitespace().next().map(str::to_string);
            }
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
        if !seen_license && let Some(value) = tag_value(line, "License") {
            seen_license = true;
            if !value.is_empty() {
                info.license = Some(value.to_string());
            }
        }
        // Every preamble `URL:` counts, indented like every
        // other tag read here; `url` keeps the first.
        if let Some(value) = tag_value(line, "URL")
            && let Some(url) = value.split_whitespace().next()
        {
            if info.url.is_none() {
                info.url = Some(url.to_string());
            }
            info.urls.push(url.to_string());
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
        if let Some(value) = tag_value(line, "Provides") {
            info.provides.push(value.to_string());
        }
        // Bare, numbered, and macro-numbered definitions all
        // reference their file, through the one definition-shape
        // reader the patch scan uses. An empty numbered
        // definition is a definition with no file, like the
        // bare empty form — never invisible.
        if let Some(definition) = numbered_tag_definition(line, "Source") {
            info.sources.push(definition.value.to_string());
        }
        if let Some(definition) = numbered_tag_definition(line, "Patch") {
            info.patches.push(definition.value.to_string());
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
        // The other spec's name fills a missing `Name:` or joins
        // `other_names` below, never both.
        let mut other_name = other.name;
        if self.name.is_none() {
            self.name = other_name.take();
        }
        if self.version.is_none() {
            self.version = other.version;
            self.version_raw = other.version_raw;
        }
        if self.epoch.is_none() {
            self.epoch = other.epoch;
        }
        if self.release.is_none() {
            self.release = other.release;
        }
        if self.license.is_none() {
            self.license = other.license;
        }
        if self.url.is_none() {
            self.url = other.url;
        }
        self.urls.extend(other.urls);
        if self.source0.is_none() {
            self.source0 = other.source0;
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
        if let Some(name) = other_name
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

/// Every spec section name, canonical lowercase, without the
/// `%`: the one section set every reader classifies by.
/// File-trigger scriptlets carry the trigger kind as a suffix,
/// and each exact spelling is its own section.
const SPEC_SECTIONS: &[&str] = &[
    "package",
    "description",
    "prep",
    "generate_buildrequires",
    "conf",
    "build",
    "install",
    "check",
    "clean",
    "pre",
    "post",
    "preun",
    "postun",
    "pretrans",
    "posttrans",
    "preuntrans",
    "postuntrans",
    "verifyscript",
    "trigger",
    "triggerin",
    "triggerun",
    "triggerpostun",
    "triggerprein",
    "filetrigger",
    "filetriggerin",
    "filetriggerun",
    "filetriggerpostun",
    "transfiletrigger",
    "transfiletriggerin",
    "transfiletriggerun",
    "transfiletriggerpostun",
    "sepolicy",
    "files",
    "end",
    "changelog",
    "sourcelist",
    "patchlist",
];

/// The canonical lowercase section name a directive token
/// opens (`%Package` and `%PACKAGE` are both `Some("package")`),
/// or `None` when it opens no section. Section names are
/// case-insensitive in rpm, unlike the conditional and parser
/// directives, and the match is exact: a token that merely
/// starts with a section name (`%preparation`,
/// `%filetriggerfoo`, `%filetrigger-foo`) opens nothing. One
/// classification for every reader — `parse_spec`,
/// [`scan_spec_lines`], the validator patch scan, the OBS meta
/// reader — so they cannot disagree about where a section
/// starts or which section it is; compare the canonical name,
/// never the token as written.
pub fn spec_section_name(token: &str) -> Option<&'static str> {
    let name = token.strip_prefix('%')?;
    SPEC_SECTIONS
        .iter()
        .copied()
        .find(|section| name.eq_ignore_ascii_case(section))
}

/// Whether a directive token opens a spec section, ending any
/// open `%sourcelist` / `%patchlist` list: the boolean form of
/// [`spec_section_name`], exact and case-insensitive.
pub fn is_spec_section_directive(token: &str) -> bool {
    spec_section_name(token).is_some()
}

/// Whether a directive token is a conditional directive: the
/// `%if` family rpm supports, the mid-block `%else`/`%elif`
/// forms, and `%endif`. Exact-case, like rpm: `%IF` is an
/// unknown tag there, not a conditional, unlike the
/// case-insensitive section names. One set for every reader
/// that must not mistake a conditional for content — list
/// sections in `parse_spec` and in the patch scan alike.
pub fn is_conditional_directive(token: &str) -> bool {
    matches!(
        token,
        "%if"
            | "%ifarch"
            | "%ifnarch"
            | "%ifos"
            | "%ifnos"
            | "%elif"
            | "%elifarch"
            | "%elifos"
            | "%else"
            | "%endif"
    )
}

/// Whether a directive token is a parser directive rpm evaluates
/// before section parsing — a macro definition or removal, a
/// build conditional, an include, or a `%dnl` comment line.
/// Exact-case, like rpm: `%DEFINE` defines nothing there,
/// unlike the case-insensitive section names. Inside
/// a `%sourcelist` / `%patchlist` list such a line names no file,
/// in `parse_spec` and in the patch scan alike; a list entry that
/// is a macro expansion (`%{name}.patch`) is none of these and
/// still counts.
pub fn is_parser_directive(token: &str) -> bool {
    matches!(
        token,
        "%define"
            | "%global"
            | "%undefine"
            | "%bcond"
            | "%bcond_with"
            | "%bcond_without"
            | "%include"
            | "%dnl"
    )
}

/// A conditional-opener line: `%if`, `%ifarch`, `%ifnarch`,
/// `%ifos`, `%ifnos` — the whole set rpm supports. `%else` /
/// `%elif` / `%elifarch` / `%elifos` are mid-block and do not
/// change the depth.
fn is_if_line(trimmed: &str) -> bool {
    matches!(
        trimmed.split_whitespace().next().unwrap_or_default(),
        "%if" | "%ifarch" | "%ifnarch" | "%ifos" | "%ifnos"
    )
}

/// A `%endif` line: it closes a conditional block.
fn is_endif_line(trimmed: &str) -> bool {
    trimmed.split_whitespace().next() == Some("%endif")
}

/// The number of a `Source:`/`Patch:` definition: absent (bare
/// `Patch:` is Patch0), digits, or a macro expansion
/// (`Patch%{n}:`, `Patch1%{n}:`) whose number cannot be judged
/// here — the definition still names its file either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagNumber<'a> {
    Bare,
    Numbered(&'a str),
    Macro,
}

/// One `Source:`/`Patch:` definition line: its number shape and
/// the value after the tag colon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumberedTagDefinition<'a> {
    pub number: TagNumber<'a>,
    pub value: &'a str,
}

/// The file a definition value names: its first token, or
/// empty when the value is empty or only a comment
/// (`Patch0: # fix.patch` names no file, like the bare empty
/// form).
fn definition_value(value: &str) -> &str {
    match value.split_whitespace().next() {
        Some(token) if !token.starts_with('#') => token,
        _ => "",
    }
}

/// Typed closer stack for one macro span: each `%{`/`%(` opener
/// is a frame carrying its closer and a plain-delimiter depth.
/// rpm counts a plain opener anywhere inside a macro of the
/// matching type, even nested in the other type: in
/// `%{?with_x:%(echo {)foo}%{P:0}}` the plain `{` is balanced
/// by the `}` after `foo`, so the expansion stays inside the
/// conditional. A plain opener therefore increments the
/// nearest ancestor macro frame of its type, and its closer
/// decrements that frame; a plain opener with no matching
/// ancestor (`%(echo {)` ends at its `)`, parenthesised text
/// in `%{?with_x:(foo)%{P:0}}` closes nothing) and a closer
/// with no plain depth to balance are ignored. A shell
/// opener (`${`, `$(`) in a macro body follows the same
/// ancestor rule, and only with no matching ancestor opens
/// a shell frame, as does a brace group or subshell with
/// no matching ancestor — so `${HOME}`, `{ echo; }`, and
/// `{a,b}` inside `%{expand:` keep the body open, and a
/// closer whose matching frame sits under shell frames
/// only still closes that frame: a shell frame never
/// buries a macro closer (`%(echo {)`,
/// `%{?with_x:(}foo}`). One model for every macro-span
/// scan, so the scans cannot drift apart.
/// What a shell frame's contents are: word text
/// (`${...}`, an extglob group), array elements
/// (`a=(...)`), or a command list (`$(...)`, `<(...)`,
/// a subshell or brace group). The kind travels with
/// the frame so every scan judges punctuation,
/// whitespace, redirection, and quotes inside it by
/// the same class: word/array contents are token text,
/// a command list starts a command position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ShellKind {
    Word,
    Array,
    Command,
}

impl ShellKind {
    /// Contents are token text, never commands.
    #[doc(hidden)]
    pub fn is_word(self) -> bool {
        matches!(self, ShellKind::Word | ShellKind::Array)
    }
}

#[derive(Debug, Default, Clone)]
#[doc(hidden)]
pub struct MacroClosers {
    frames: Vec<MacroFrame>,
}

/// One open frame: a macro (`%{`/`%(`) or, in the macro-body
/// scan, a shell expansion or group (`${`, `$(`, `{`, `(`).
#[derive(Debug, Clone)]
struct MacroFrame {
    closer: char,
    plain_depth: usize,
    /// Opened on an earlier line of a macro body: shell
    /// quotes inside it are body shell state, unlike a
    /// same-line straddle.
    carried: bool,
    /// Shell openers (`${`, `$(`) matching this frame,
    /// innermost last, each with its kind: a quote
    /// inside one is a shell quote, unlike one after a
    /// plain opener, and its kind classifies the
    /// contents.
    shell_kinds: Vec<ShellKind>,
    shell: bool,
    /// The kind of a shell frame's contents; `None` on
    /// a macro frame.
    shell_kind: Option<ShellKind>,
    /// Whether this macro frame's body is macro text
    /// rather than spec text: a definition body, a
    /// non-expanding invocation body (`%{lua:`, `%(...`,
    /// `%{macro:args}`), and anything nested inside one
    /// suppress; an immediate-expansion generator at
    /// spec level (`%{expand:`, `%{?cond:`, `%{!?cond:`)
    /// does not, because rpm expands its body inline as
    /// spec structure. Only `MacroCoverage` clears it,
    /// on the frame it just opened; every other scan
    /// leaves it set and never reads it.
    suppressing: bool,
}

impl MacroClosers {
    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Open frame count, for a scan that must know whether a
    /// delimiter popped a frame it opened.
    pub(crate) fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Open macro (`%{`/`%(`) frame count, shell frames
    /// excluded: a shell expansion left open in a script
    /// section is shell text, not macro coverage.
    pub(crate) fn macro_frame_count(&self) -> usize {
        self.frames.iter().filter(|frame| !frame.shell).count()
    }

    /// Open suppressing macro frame count: the frames
    /// whose body lines are macro text, generator spans
    /// excluded.
    pub(crate) fn suppressing_macro_frame_count(&self) -> usize {
        self.frames
            .iter()
            .filter(|frame| !frame.shell && frame.suppressing)
            .count()
    }

    /// Mark the innermost macro frame a generator span:
    /// its body lines are spec text. Called by
    /// `MacroCoverage` on the frame it just opened.
    pub(crate) fn mark_innermost_generator(&mut self) {
        if let Some(frame) = self.frames.iter_mut().rev().find(|frame| !frame.shell) {
            frame.suppressing = false;
        }
    }

    /// The innermost open frame's closer, when one is open.
    pub(crate) fn innermost_closer(&self) -> Option<char> {
        self.frames.last().map(|frame| frame.closer)
    }

    /// Open a macro frame for a `%{` or `%(` opener.
    #[doc(hidden)]
    pub fn open_macro(&mut self, open: char) {
        self.frames.push(MacroFrame {
            closer: if open == '{' { '}' } else { ')' },
            plain_depth: 0,
            carried: false,
            shell_kinds: Vec::new(),
            shell: false,
            shell_kind: None,
            suppressing: true,
        });
    }

    /// Open a shell expansion (`${` or `$(`) in a macro
    /// body: like a plain opener, it increments the
    /// nearest ancestor macro frame of its type when one
    /// exists, so a cross-type macro nested inside the
    /// expansion (`%{expand:${x:-%(echo })}}`) buries
    /// nothing; only with no matching ancestor does it
    /// open a shell frame of its own (`${HOME}` inside
    /// `%()`, `$(...)` inside `%{}`).
    pub(crate) fn open_shell(&mut self, open: char) {
        let kind = if open == '{' {
            ShellKind::Word
        } else {
            ShellKind::Command
        };
        self.open_shell_kind(open, kind);
    }

    /// Open a shell frame of the given kind.
    pub(crate) fn open_shell_kind(&mut self, open: char, kind: ShellKind) {
        let closer = if open == '{' { '}' } else { ')' };
        if let Some(frame) = self
            .frames
            .iter_mut()
            .rev()
            .find(|frame| !frame.shell && frame.closer == closer)
        {
            frame.shell_kinds.push(kind);
        } else {
            self.frames.push(MacroFrame {
                closer,
                plain_depth: 0,
                carried: false,
                shell_kinds: Vec::new(),
                shell: true,
                shell_kind: Some(kind),
                suppressing: true,
            });
        }
    }

    /// The innermost shell kind: a shell frame's own
    /// kind, or the innermost shell opener carried on
    /// a macro frame.
    pub(crate) fn innermost_shell_kind(&self) -> Option<ShellKind> {
        self.frames
            .last()
            .and_then(|frame| frame.shell_kinds.last().copied().or(frame.shell_kind))
    }

    /// Whether the innermost open frame is word text
    /// (`${...}`, an extglob group; array contents are
    /// elements, judged separately).
    pub(crate) fn innermost_word_text(&self) -> bool {
        self.innermost_shell_kind() == Some(ShellKind::Word)
    }

    /// Mark every open frame as carried from an earlier
    /// line (the macro-body scan at a line boundary).
    pub(crate) fn mark_carried(&mut self) {
        for frame in &mut self.frames {
            frame.carried = true;
        }
    }

    /// Total shell nesting: shell frames plus shell depth
    /// carried on macro frames.
    fn shell_level(&self) -> usize {
        self.frames
            .iter()
            .map(|frame| frame.shell_kinds.len() + usize::from(frame.shell))
            .sum()
    }

    /// Whether the shell context sits inside a macro
    /// body carried from an earlier line: the shell
    /// frames themselves open on the body line, so any
    /// carried frame below them marks body shell state,
    /// unlike a same-line define straddle where no frame
    /// is carried.
    fn shell_context_carried(&self) -> bool {
        self.in_shell_context() && self.frames.iter().any(|frame| frame.carried)
    }

    /// Whether the innermost open frame is shell context
    /// (a shell frame, or a macro frame carrying shell
    /// depth): a quote there is a shell quote.
    pub(crate) fn in_shell_context(&self) -> bool {
        self.frames
            .last()
            .is_some_and(|frame| frame.shell || !frame.shell_kinds.is_empty())
    }

    /// Feed one plain delimiter inside a macro span: an
    /// opener increments the nearest matching ancestor macro
    /// frame, a closer decrements the frame it balances (the
    /// innermost frame, or an ancestor still carrying plain
    /// depth), and the innermost frame pops when its own
    /// closer arrives at plain depth zero.
    #[doc(hidden)]
    pub fn plain_or_close(&mut self, c: char) {
        self.plain(c, false);
    }

    /// Feed one plain delimiter inside a macro body: like
    /// `plain_or_close`, except a plain opener with no
    /// matching ancestor macro frame opens a shell frame, so
    /// a brace group or subshell keeps the body open.
    pub(crate) fn plain_or_shell(&mut self, c: char) {
        self.plain(c, true);
    }

    fn plain(&mut self, c: char, shell: bool) {
        let closer = match c {
            '{' => '}',
            '(' => ')',
            '}' | ')' => c,
            _ => return,
        };
        if matches!(c, '{' | '(') {
            if let Some(frame) = self
                .frames
                .iter_mut()
                .rev()
                .find(|frame| !frame.shell && frame.closer == closer)
            {
                frame.plain_depth += 1;
            } else if shell {
                // A plain group inherits the enclosing
                // kind: a subshell or brace group is a
                // command list, a group inside word text
                // or an array stays word/element text.
                let kind = self.innermost_shell_kind().unwrap_or(ShellKind::Command);
                self.frames.push(MacroFrame {
                    closer,
                    plain_depth: 0,
                    carried: false,
                    shell_kinds: Vec::new(),
                    shell: true,
                    shell_kind: Some(kind),
                    suppressing: true,
                });
            }
            return;
        }
        if let Some(frame) = self.frames.last_mut()
            && frame.closer == closer
        {
            if frame.plain_depth + frame.shell_kinds.len() > 0 {
                if !frame.shell_kinds.is_empty() {
                    frame.shell_kinds.pop();
                } else {
                    frame.plain_depth -= 1;
                }
            } else {
                self.frames.pop();
            }
            return;
        }
        if let Some(frame) =
            self.frames.iter_mut().rev().find(|frame| {
                frame.closer == closer && frame.plain_depth + frame.shell_kinds.len() > 0
            })
        {
            if !frame.shell_kinds.is_empty() {
                frame.shell_kinds.pop();
            } else {
                frame.plain_depth -= 1;
            }
            return;
        }
        // A closer whose matching frame is buried under shell
        // frames only still closes it: the shell frames were
        // plain text to rpm (`%(echo {)` ends at its `)`).
        // A matching frame buried under another macro frame
        // closes nothing here — that shape is rpm-invalid
        // where it expands, and the longer span only reports
        // conservative, never a false pass.
        if let Some(at) = self.frames.iter().rposition(|frame| frame.closer == closer)
            && self.frames[at + 1..].iter().all(|frame| frame.shell)
        {
            self.frames.truncate(at);
        }
    }
}

/// The one quote-state model for every macro-span scan
/// (macro body, logical-line joiner, shell commands,
/// brace delta, heredoc), so the scans cannot disagree
/// about where a macro span ends. A balanced quote inside
/// a macro span is inert when the span still ends on the
/// line under that reading: quoted delimiters carry no
/// brace state and the quote opens no continuation
/// (`%{expand:echo '}'}` ends at its final `}`). A quote
/// pair straddling the macro closer is plain macro text:
/// rpm ends the span at the quoted closer
/// (`%{expand:echo '} ; echo '` ends at the `}`), so
/// treating the quote as inert would leave the span open
/// and swallow the following lines. A quote opened
/// inside a macro span that does not close on the same
/// line is plain macro text, never a continuation
/// (`%{expand:echo '}`, `%{expand:don't }`). A quote in
/// shell context inside the span (a shell frame or shell
/// depth, `$(echo '}')`) is a shell quote and inert when
/// balanced. A quote opened outside a macro span is
/// shell state and may continue onto the next line.
/// Inside double quotes a backslash escapes the next
/// character; inside single quotes it is literal.
#[derive(Debug, Default)]
pub(crate) struct QuoteState {
    open: Option<char>,
    escaped: bool,
    /// A quote judged plain macro text (straddling the
    /// closer): the whole segment until its closing quote
    /// on the same line is shell-quoted in the expanded
    /// reading, so it carries no command, separator,
    /// heredoc, brace, comment, or other-quote state;
    /// macro-span delimiters still feed the closer stack
    /// and a macro opener inside it opens a live macro
    /// frame. The closing quote is macro text too, never
    /// a shell quote opening a continuation after the
    /// span ends.
    plain: Option<char>,
    /// Backslash escape inside a plain double-quoted
    /// segment: the next character cannot close it.
    plain_escaped: bool,
    /// The open quote is a `$'...'` ANSI-C quote, where
    /// a backslash escapes the next character.
    ansi: bool,
}

impl QuoteState {
    pub(crate) fn is_open(&self) -> bool {
        self.open.is_some() || self.plain.is_some()
    }

    /// Whether the scanner is inside a plain-quote
    /// segment (see `plain`).
    pub(crate) fn plain_segment(&self) -> bool {
        self.plain.is_some()
    }

    /// Whether the next plain-segment character is
    /// backslash-escaped.
    pub(crate) fn plain_escaped(&self) -> bool {
        self.plain_escaped
    }

    /// The plain-segment quote, when a segment is open.
    pub(crate) fn plain_quote(&self) -> Option<char> {
        self.plain
    }

    /// The shell quote currently open, if any.
    pub(crate) fn open_quote(&self) -> Option<char> {
        self.open
    }

    /// Whether the next quoted character is
    /// backslash-escaped (`"\$(...)"` is literal text).
    pub(crate) fn escaped(&self) -> bool {
        self.escaped
    }

    /// End the plain segment: expanded text (a quote
    /// inside a macro nested in the segment) paired
    /// with its opening quote.
    pub(crate) fn end_plain(&mut self) {
        self.plain = None;
        self.plain_escaped = false;
    }

    /// Open a `$'...'` ANSI-C quote.
    pub(crate) fn open_ansi(&mut self) {
        self.open = Some('\'');
        self.ansi = true;
        self.escaped = false;
    }

    /// Reopen a plain segment a nested macro's expanded
    /// quote toggled back on.
    pub(crate) fn reopen_plain(&mut self, quote: char) {
        self.plain = Some(quote);
        self.plain_escaped = false;
    }

    /// Feed one plain-segment character: it is inert
    /// text; only an unescaped closing quote ends the
    /// segment, and a backslash inside a plain
    /// double-quoted segment escapes the next character.
    pub(crate) fn feed_plain(&mut self, c: char) {
        if self.plain_escaped {
            self.plain_escaped = false;
        } else if c == '\\' && self.plain == Some('"') {
            self.plain_escaped = true;
        } else if self.plain == Some(c) {
            self.plain = None;
        }
    }

    /// Feed one character, with the rest of the line after
    /// it and the macro closer stack at this point (`body`
    /// for the macro-body scan, whose plain openers open
    /// shell frames). Returns true when the character is
    /// quote syntax or quoted text and carries no
    /// delimiter, separator, or comment state.
    pub(crate) fn feed(
        &mut self,
        c: char,
        rest: &[char],
        closers: &MacroClosers,
        body: bool,
    ) -> bool {
        if self.escaped {
            self.escaped = false;
            return true;
        }
        if self.plain.is_some() {
            self.feed_plain(c);
            return true;
        }
        if let Some(open) = self.open {
            if c == '\\' && (open == '"' || self.ansi) {
                self.escaped = true;
            } else if c == open {
                self.open = None;
                self.ansi = false;
            }
            return true;
        }
        if matches!(c, '\'' | '"') {
            if !closers.is_empty() && !quote_is_inert(c, rest, closers, body) {
                if quote_closes_at(c, rest).is_some() {
                    self.plain = Some(c);
                    self.plain_escaped = false;
                }
                return false;
            }
            self.open = Some(c);
            return true;
        }
        false
    }
}

/// Whether a quote opening inside a macro span is inert:
/// it closes on the line, and either the span still ends
/// on the line with the quoted segment inert, or the
/// span ends on the line under neither reading (a
/// multiline body whose closer is on a later line).
/// Shell context alone does not make it inert: a quote
/// pair straddling the closer inside a shell frame
/// (`%{expand:$(echo '} ; echo '`) is plain macro text
/// like any other straddle, because the shell construct
/// never closes on the line and only the plain reading
/// ends the span. The balanced shell quote
/// (`%{expand:$(echo '}')}`) ends the span under the
/// inert reading, and a shell quote in a body carried
/// from an earlier line whose construct closes after
/// the quote (`echo $(echo '}')` inside a multiline
/// `%{expand:` body) is body shell state. When only the
/// plain reading ends the span otherwise, the quote pair
/// straddles the closer and the quote is plain macro
/// text.
fn quote_is_inert(quote: char, rest: &[char], closers: &MacroClosers, body: bool) -> bool {
    let Some(close_at) = quote_closes_at(quote, rest) else {
        return false;
    };
    // A macro opener inside the quoted segment is live
    // macro text in the segment (macro expansion
    // precedes shell quoting), so the quote is a plain
    // segment even when a plain brace pair inside the
    // nested macro keeps the span open on the line
    // under the plain reading.
    let segment = &rest[..close_at];
    let mut i = 0;
    while i < segment.len() {
        if segment[i] == '%' && segment.get(i + 1) == Some(&'%') {
            i += 2;
            continue;
        }
        if segment[i] == '%' && matches!(segment.get(i + 1), Some('{' | '(')) {
            return false;
        }
        i += 1;
    }
    let inert_after = simulate_span(closers, &rest[close_at + 1..], body);
    if inert_after.is_empty() {
        return true;
    }
    if closers.in_shell_context()
        && closers.shell_context_carried()
        && inert_after.shell_level() < closers.shell_level()
    {
        return true;
    }
    !simulate_span(closers, rest, body).is_empty()
}

/// The closer stack after feeding `chars` as macro-span
/// text: macro and (in the body scan) shell openers open
/// frames, plain delimiters follow the shared model, and
/// a backslash escapes the next character, as in rpm.
fn simulate_span(closers: &MacroClosers, chars: &[char], body: bool) -> MacroClosers {
    let mut closers = closers.clone();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => i += 1,
            '%' if matches!(chars.get(i + 1), Some('{' | '(')) => {
                closers.open_macro(chars[i + 1]);
                i += 1;
            }
            '$' if body && matches!(chars.get(i + 1), Some('{' | '(')) => {
                closers.open_shell(chars[i + 1]);
                i += 1;
            }
            '{' | '(' | '}' | ')' if body => closers.plain_or_shell(c),
            '{' | '(' | '}' | ')' => closers.plain_or_close(c),
            _ => {}
        }
        i += 1;
    }
    closers
}

/// Where `quote` closes in `rest`, honouring backslash
/// escapes inside double quotes.
fn quote_closes_at(quote: char, rest: &[char]) -> Option<usize> {
    let mut escaped = false;
    for (at, &c) in rest.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote == '"' {
            escaped = true;
        } else if c == quote {
            return Some(at);
        }
    }
    None
}

/// What one character is to a scan, under the shared
/// scanner-state model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ScanStep {
    /// Quoted, escaped, or comment text: no delimiter,
    /// separator, or operator state.
    Inert,
    /// A comment starts here and runs to end of line.
    Comment,
    /// A `%{`/`%(` opener; the next character is consumed
    /// with it.
    MacroOpen,
    /// A shell-expansion opener (`${`, `$(`, `<(`, `>(`,
    /// an extglob or array group) with its frame kind;
    /// the next character is consumed with it.
    ShellOpen(ShellKind),
    /// A `%%` literal-percent segment; the next
    /// character is consumed with it and opens nothing.
    EscapedPercent,
    /// A `%{`/`%(` opener inside a plain-quote segment:
    /// live macro text inside inert segment text; the next
    /// character is consumed with it.
    PlainMacroOpen,
    /// The delimiter closing a macro opened inside a
    /// plain-quote segment; the segment resumes after it.
    PlainMacroClose,
    /// A plain delimiter, already fed to the closer stack
    /// when inside a macro span.
    Delimiter,
    /// Ordinary text.
    Text,
}

/// The one scanner-state model every macro-span scan
/// routes through, so the scans cannot drift apart on
/// where a span ends or what carries state. The audit
/// table, state kind by scan:
///
/// | state | body/joiner/shell/brace/heredoc | conditional/numbered |
/// |---|---|---|
/// | quote | span-scoped `QuoteState`, shell context included; a quote inside a word-text expansion (`${}`, extglob) opens word-quote state protecting the frame closer, and a command opener inside double quotes (word or shell) opens a command frame | blind (rpm span parsing is quote-blind; no shell state is judged there) |
/// | plain segment | inert until the plain closing quote; span delimiters feed the closer stack and a `%{`/`%(` opener inside it opens a live macro frame whose content feeds segment/shell state as expanded text (its quote toggles the segment, its separator splits) until it closes | blind (macro text) |
/// | escape | backslash escapes the next character, in and out of a span | same, inside the span |
/// | comment | `#` at word start outside a span runs to end of line; inside a span or a word-text expansion it is macro/expansion text | blind (macro text) |
/// | word start | whitespace/separator/redirection and the metacharacter delimiters `(`/`)` outside a span; `{`/`}` are token text and macro or shell-expansion syntax preserves adjacency, so a `#` attached to a brace or an expansion (`${x}#`, `$(...)#`) is token text | n/a |
/// | macro span | `MacroClosers` ancestor rule | same |
/// | shell opener | typed `ShellKind` frame (word/array/command) in every scan: word/array contents are token text, a command frame starts a command position; body scan carries kinds on the closer stack, other scans on the shell stack; plain groups inherit the enclosing kind | plain delimiter |
/// | percent | `%%` is one literal segment in plain segment, nested macro, macro span, and ordinary scans alike; only an unescaped `%{`/`%(` opens a frame | same |
/// | heredoc delimiter word | one segment composition: escape/quote segments name the word, braces are word characters, a quoted empty segment is the empty delimiter, `%%` is a literal percent, and a literal `%{expand:}` segment expands in place quoted, unquoted, or escaped, and a `$'...'`/`$"..."` segment names the word with escapes decoded; any other macro/`$` segment is unjudgeable | n/a |
///
/// A heredoc operator inside a span or a plain segment
/// is therefore macro/quoted text, never a certain
/// heredoc, and an escaped or commented closer closes
/// nothing in any scan.
///
/// Bound: plausible spec shapes are judged exactly —
/// ordinary commands, separators, quotes and escapes
/// (an escaped shell opener is literal text), typed
/// word/array/command frames, common heredocs,
/// function/define bodies, macro conditionals, and
/// `%%` literal segments in quoted and attached tokens
/// alike. Exotic composition fails closed as
/// unjudgeable instead of growing machinery to judge it
/// exactly: a patch construct inside arithmetic
/// (`$((...))`, `((...))`), and a shell frame or
/// comment inside a macro nested in a plain-quote
/// segment (including a comment spelled in a later
/// macro after the segment toggled off). The caller
/// reports those lines skipped, never a silently wrong
/// applied/not-applied verdict. Named limits inside
/// the bound: backtick nesting is not tracked (a `#`
/// attached to a closing backtick still reads as a
/// comment), a macro opener inside a shell quote or a
/// comment or behind a backslash outside a plain
/// segment or a heredoc word is not judged as a macro
/// command, a conditional expansion that may vanish
/// still makes an attached `#` token text, and the
/// plain-closer truncation nit on `MacroClosers`
/// stands.
#[derive(Debug)]
#[doc(hidden)]
pub struct ScannerState {
    closers: MacroClosers,
    /// Shell-expansion frames outside a macro span, for
    /// word-start adjacency and delimiter class.
    shell_closers: MacroClosers,
    /// Macro frames opened inside a plain-quote segment
    /// and still open; segment state is suspended while
    /// one is open.
    plain_nested: usize,
    /// The plain segment's quote, remembered while a
    /// nested macro's expanded quote has toggled the
    /// segment off.
    segment_quote: Option<char>,
    /// Quote state inside a word-text frame: it
    /// protects the frame closer (`${x:-'}'}`) without
    /// admitting other shell state.
    word_quote: Option<char>,
    word_quote_escaped: bool,
    /// The word-frame quote is `$'...'` ANSI-C.
    word_quote_ansi: bool,
    /// A `$` just fed: a following `'` opens an ANSI-C
    /// quote, not a plain single quote.
    ansi_pending: bool,
    /// Shell-stack depths of command frames opened
    /// inside double quotes, so their closer pops the
    /// frame instead of feeding the quote.
    quoted_command_depths: Vec<usize>,
    /// An exotic construct beyond the judged bound (a
    /// shell frame or comment inside a macro nested in a
    /// plain-quote segment): the caller reports the line
    /// unjudgeable instead of judging it exactly.
    exotic_construct: bool,
    /// A nested macro's expanded quote toggled the plain
    /// segment off: expanded text after it is shell text,
    /// and a comment spelled inside a later macro is
    /// exotic composition.
    segment_toggled_off: bool,
    /// The previous character fed, for expanded-text
    /// word-start checks the caller's token state cannot
    /// see inside a macro token.
    prev_char: Option<char>,
    /// The next character is the delimiter of an escaped
    /// shell opener (`\$(`, `\${`): token text, never a
    /// frame or command split.
    escaped_delimiter: bool,
    quote: QuoteState,
    escaped: bool,
    comment: bool,
    body: bool,
    shell_state: bool,
    /// Whether the next character starts a word, for the
    /// comment rule. The shell-command scan drives this
    /// from its token state instead.
    #[doc(hidden)]
    pub at_word_start: bool,
}

impl ScannerState {
    /// A script-line scan: shell quote/comment state
    /// outside macro spans, plain delimiters inside.
    #[doc(hidden)]
    pub fn span() -> Self {
        Self::new(MacroClosers::default(), false, true)
    }

    /// The macro-body scan over a closer stack carried
    /// across lines: shell openers and plain openers open
    /// shell frames/depth inside the body.
    #[doc(hidden)]
    pub fn body(mut closers: MacroClosers) -> Self {
        closers.mark_carried();
        Self::new(closers, true, true)
    }

    /// A macro-span-only scan (conditional span, macro
    /// number): quote- and comment-blind like rpm span
    /// parsing, escape and closer state shared.
    #[doc(hidden)]
    pub fn macro_only() -> Self {
        Self::new(MacroClosers::default(), false, false)
    }

    fn new(closers: MacroClosers, body: bool, shell_state: bool) -> Self {
        Self {
            closers,
            shell_closers: MacroClosers::default(),
            plain_nested: 0,
            segment_quote: None,
            word_quote: None,
            word_quote_escaped: false,
            word_quote_ansi: false,
            ansi_pending: false,
            quoted_command_depths: Vec::new(),
            exotic_construct: false,
            segment_toggled_off: false,
            prev_char: None,
            escaped_delimiter: false,
            quote: QuoteState::default(),
            escaped: false,
            comment: false,
            body,
            shell_state,
            at_word_start: true,
        }
    }

    #[doc(hidden)]
    pub fn in_macro(&self) -> bool {
        !self.closers.is_empty()
    }

    /// Whether the scanner is inside a shell expansion
    /// outside a macro span.
    #[doc(hidden)]
    pub fn in_shell_expansion(&self) -> bool {
        !self.shell_closers.is_empty()
    }

    /// Whether the innermost shell expansion is word
    /// text (`${...}`, an extglob group), whose contents
    /// carry no shell state.
    #[doc(hidden)]
    pub fn in_word_text_expansion(&self) -> bool {
        self.shell_kind() == Some(ShellKind::Word)
    }

    /// The innermost shell frame kind, on the shell
    /// stack outside a macro span or carried on the
    /// closer stack inside one.
    #[doc(hidden)]
    pub fn shell_kind(&self) -> Option<ShellKind> {
        self.shell_closers
            .innermost_shell_kind()
            .or_else(|| self.closers.innermost_shell_kind())
    }

    /// Shell-expansion frames currently open outside a
    /// macro span.
    #[doc(hidden)]
    pub fn shell_frame_count(&self) -> usize {
        self.shell_closers.frame_count()
    }

    /// Whether a macro nested in a plain segment is
    /// open: its content is expanded text, judged as
    /// shell/macro text, not segment text.
    #[doc(hidden)]
    pub fn in_plain_nested(&self) -> bool {
        self.plain_nested > 0
    }

    /// Whether a plain-quote segment is currently open
    /// (a nested macro's expanded quote may have
    /// toggled it off).
    #[doc(hidden)]
    pub fn plain_segment_open(&self) -> bool {
        self.quote.plain_segment()
    }

    /// The closer of the innermost macro nested in a
    /// plain segment, when one is open: expanded text
    /// ends there, so a heredoc delimiter word inside
    /// it stops before it.
    #[doc(hidden)]
    pub fn plain_nested_closer(&self) -> Option<char> {
        if self.plain_nested > 0 {
            self.closers.innermost_closer()
        } else {
            None
        }
    }

    #[doc(hidden)]
    pub fn quote_open(&self) -> bool {
        self.quote.is_open() || self.word_quote.is_some()
    }

    #[doc(hidden)]
    pub fn is_escaped(&self) -> bool {
        self.escaped
    }

    /// Whether an exotic construct beyond the judged
    /// bound stood in the scanned text.
    #[doc(hidden)]
    pub fn exotic_construct(&self) -> bool {
        self.exotic_construct
    }

    /// Open a macro frame for an opener the caller has
    /// already consumed (the conditional scan's `%{?`).
    #[doc(hidden)]
    pub fn open_macro_frame(&mut self, open: char) {
        self.closers.open_macro(open);
    }

    #[doc(hidden)]
    pub fn into_closers(self) -> MacroClosers {
        self.closers
    }

    /// Suppressing macro frames currently open (see
    /// `MacroFrame::suppressing`).
    pub(crate) fn suppressing_macro_depth(&self) -> usize {
        self.closers.suppressing_macro_frame_count()
    }

    /// Mark the macro frame just opened a generator span.
    pub(crate) fn mark_innermost_generator(&mut self) {
        self.closers.mark_innermost_generator();
    }

    /// Feed one character, with the rest of the line after
    /// it (for the span-scoped quote decision) and the
    /// next character (for opener recognition).
    #[doc(hidden)]
    pub fn step(&mut self, c: char, rest: &[char], next: Option<char>) -> ScanStep {
        let step = self.step_inner(c, rest, next);
        self.prev_char = Some(c);
        step
    }

    fn step_inner(&mut self, c: char, rest: &[char], next: Option<char>) -> ScanStep {
        if self.comment {
            return ScanStep::Inert;
        }
        if self.escaped_delimiter {
            self.escaped_delimiter = false;
            if matches!(c, '{' | '(') {
                self.at_word_start = false;
                return ScanStep::Inert;
            }
        }
        if self.escaped {
            self.escaped = false;
            if self.shell_state && self.shell_opener(c, next).is_some() {
                if self.plain_nested > 0 && self.quote.plain_segment() {
                    self.exotic_construct = true;
                } else if !self.in_macro() || self.plain_nested > 0 {
                    // Outside a macro span the delimiter of
                    // an escaped opener is token text; inside
                    // a span it still feeds the closer stack,
                    // as rpm span parsing reads it.
                    self.escaped_delimiter = true;
                }
            }
            self.at_word_start = false;
            return ScanStep::Inert;
        }
        if self.shell_state && (self.quote.plain_segment() || self.plain_nested > 0) {
            if self.plain_nested > 0 {
                if self.quote.plain_segment() && self.shell_opener(c, next).is_some() {
                    // A shell frame inside the segment is
                    // exotic composition beyond the judged
                    // bound: flag it unjudgeable rather than
                    // modelling segment/shell interaction.
                    self.exotic_construct = true;
                }
                if c == '#'
                    && !self.quote.plain_segment()
                    && (self.at_word_start
                        || matches!(
                            self.prev_char,
                            Some(':' | ' ' | '\t' | ';' | '|' | '&' | '(' | '{')
                        ))
                {
                    // A comment in expanded nested text is
                    // likewise exotic composition.
                    self.exotic_construct = true;
                }
                // A macro opened inside the plain segment:
                // its content is expanded text (macro
                // expansion precedes shell quoting), fed
                // through segment and shell state as the
                // expanded reading judges it — a quote
                // matching the segment's toggles the
                // segment, a separator splits commands,
                // and the segment around it resumes (or
                // not) when the macro closes.
                if c == '%' && next == Some('%') {
                    self.at_word_start = false;
                    return ScanStep::EscapedPercent;
                }
                if c == '%' && matches!(next, Some('{' | '(')) {
                    self.closers.open_macro(next.expect("checked opener"));
                    self.plain_nested += 1;
                    return ScanStep::MacroOpen;
                }
                if let Some(kind) = self.shell_opener(c, next)
                    && !self.quote.plain_segment()
                {
                    self.shell_closers
                        .open_shell_kind(next.expect("checked opener"), kind);
                    self.at_word_start = kind == ShellKind::Command;
                    return ScanStep::ShellOpen(kind);
                }
                if matches!(c, '\'' | '"') {
                    let segment = self.quote.plain_quote().or(self.segment_quote);
                    if segment == Some(c) && !self.quote.plain_escaped() {
                        if self.quote.plain_segment() {
                            self.segment_quote = segment;
                            self.quote.end_plain();
                            self.segment_toggled_off = true;
                        } else {
                            self.quote.reopen_plain(c);
                            self.segment_toggled_off = false;
                        }
                        self.at_word_start = false;
                        return ScanStep::Inert;
                    }
                    if self.quote.plain_segment() {
                        // The other quote inside the segment
                        // is segment text.
                        self.quote.feed_plain(c);
                        self.at_word_start = false;
                        return ScanStep::Inert;
                    }
                    if self.quote.feed(c, rest, &self.closers, self.body) {
                        self.at_word_start = false;
                        return ScanStep::Inert;
                    }
                    // The expanded quote straddles the
                    // nested closer: a new plain segment.
                    self.segment_quote = Some(c);
                    self.at_word_start = false;
                    return ScanStep::Text;
                }
                if self.quote.is_open() && !self.quote.plain_segment() {
                    // A shell quote opened by expanded text
                    // inside the nested macro.
                    let _ = self.quote.feed(c, rest, &self.closers, self.body);
                    self.at_word_start = false;
                    return ScanStep::Inert;
                }
                if c == '\\' {
                    self.escaped = true;
                    self.at_word_start = false;
                    return ScanStep::Inert;
                }
                if matches!(c, '{' | '(' | '}' | ')') {
                    if self.in_shell_expansion()
                        && (matches!(c, '{' | '(')
                            || self.shell_closers.innermost_closer() == Some(c))
                    {
                        self.shell_closers.plain_or_shell(c);
                        self.at_word_start = false;
                        return ScanStep::Delimiter;
                    }
                    let before = self.closers.frame_count();
                    if self.body {
                        self.closers.plain_or_shell(c);
                    } else {
                        self.closers.plain_or_close(c);
                    }
                    let popped = before.saturating_sub(self.closers.frame_count());
                    self.plain_nested = self.plain_nested.saturating_sub(popped);
                    if self.plain_nested == 0 {
                        self.segment_quote = None;
                    }
                    self.at_word_start = false;
                    return if self.plain_nested == 0 && popped > 0 {
                        ScanStep::PlainMacroClose
                    } else {
                        ScanStep::Delimiter
                    };
                }
                self.at_word_start = c.is_whitespace()
                    || matches!(c, ';' | '|' | '&' | '`' | '<' | '>')
                    || (c == ':' && self.segment_toggled_off);
                return ScanStep::Text;
            }
            if c == '%' && next == Some('%') {
                // `%%` inside the segment is a literal
                // percent segment; the `{` after it opens
                // nothing.
                self.quote.feed_plain(c);
                self.at_word_start = false;
                return ScanStep::EscapedPercent;
            }
            if c == '%' && matches!(next, Some('{' | '(')) {
                // A macro opener inside the segment is live
                // macro text even behind the segment's escape
                // (`\%{expand:}` expands in rpm): it opens a
                // frame, and the segment resumes when the
                // frame closes.
                self.segment_quote = self.quote.plain_quote();
                self.quote.feed_plain(c);
                self.closers.open_macro(next.expect("checked opener"));
                self.plain_nested = 1;
                return ScanStep::PlainMacroOpen;
            }
            // Plain-quote segment: inert shell-quoted text
            // in the expanded reading; only an unescaped
            // macro-span delimiter still feeds the closer
            // stack, so the span ends where rpm ends it
            // and nothing in the segment carries command,
            // separator, heredoc, brace, comment, or
            // other-quote state.
            if self.in_macro() && !self.quote.plain_escaped() && matches!(c, '{' | '(' | '}' | ')')
            {
                if self.body {
                    self.closers.plain_or_shell(c);
                } else {
                    self.closers.plain_or_close(c);
                }
            }
            self.quote.feed_plain(c);
            self.at_word_start = false;
            return ScanStep::Inert;
        }
        // A command opener inside double quotes (shell or
        // word-frame) still runs its command list; the
        // quote resumes when the frame closes.
        if self.shell_state
            && (self.quote.open_quote() == Some('"') || self.word_quote == Some('"'))
            && !self.quote.escaped()
            && !self.word_quote_escaped
            && matches!(c, '$' | '<' | '>')
            && next == Some('(')
        {
            self.quoted_command_depths
                .push(self.shell_closers.frame_count());
            self.shell_closers.open_shell_kind('(', ShellKind::Command);
            self.at_word_start = true;
            return ScanStep::ShellOpen(ShellKind::Command);
        }
        if self.shell_state
            && self
                .quoted_command_depths
                .last()
                .is_some_and(|depth| self.shell_closers.frame_count() == depth + 1)
            && c == ')'
            && self.shell_closers.innermost_closer() == Some(')')
        {
            self.shell_closers.plain_or_shell(c);
            self.quoted_command_depths.pop();
            self.at_word_start = false;
            return ScanStep::Delimiter;
        }
        // Quote state inside a word-text frame protects
        // its closer without admitting other shell state:
        // `${x:-'}'}` ends at the final `}`, and the
        // separator after it judges.
        if self.shell_state && self.shell_closers.innermost_word_text() {
            // Word-quote state on the shell stack only:
            // inside a macro span the span-scoped quote
            // decision judges the quote (a straddling
            // quote is a plain segment, not word text).
            if let Some(open) = self.word_quote {
                if self.word_quote_escaped {
                    self.word_quote_escaped = false;
                } else if c == '\\' && (open == '"' || self.word_quote_ansi) {
                    self.word_quote_escaped = true;
                } else if c == open {
                    self.word_quote = None;
                    self.word_quote_ansi = false;
                }
                self.at_word_start = false;
                return ScanStep::Inert;
            }
            if matches!(c, '\'' | '"') {
                self.word_quote = Some(c);
                self.word_quote_ansi = self.ansi_pending && c == '\'';
                self.ansi_pending = false;
                self.at_word_start = false;
                return ScanStep::Inert;
            }
        }
        if self.shell_state && self.ansi_pending && c == '\'' && !self.in_macro() {
            self.ansi_pending = false;
            self.quote.open_ansi();
            self.at_word_start = false;
            return ScanStep::Inert;
        }
        self.ansi_pending = false;
        if self.shell_state
            && !self.in_word_text_expansion()
            && (self.quote.is_open() || matches!(c, '\'' | '"'))
            && self.quote.feed(c, rest, &self.closers, self.body)
        {
            self.at_word_start = false;
            return ScanStep::Inert;
        }
        if self.shell_state
            && c == '#'
            && self.in_macro()
            && self.segment_toggled_off
            && matches!(
                self.prev_char,
                Some(':' | ' ' | '\t' | ';' | '|' | '&' | '(' | '{')
            )
        {
            self.exotic_construct = true;
        }
        if self.shell_state
            && c == '#'
            && self.at_word_start
            && !self.in_macro()
            && !self.in_word_text_expansion()
        {
            self.comment = true;
            return ScanStep::Comment;
        }
        if c == '\\' {
            // An escaped character is text in every scan,
            // in and out of a macro span: `\}` closes
            // nothing, as in rpm.
            self.escaped = true;
            self.at_word_start = false;
            return ScanStep::Inert;
        }
        if c == '%' && next == Some('%') {
            // `%%` is one literal percent segment in every
            // scan: only an unescaped `%{`/`%(` after it
            // (`%%%{`) opens a macro frame.
            self.at_word_start = false;
            return ScanStep::EscapedPercent;
        }
        if c == '%' && matches!(next, Some('{' | '(')) {
            self.closers.open_macro(next.expect("checked opener"));
            // The expanded content stands where the macro stood:
            // word-start state carries into it.
            return ScanStep::MacroOpen;
        }
        if self.body && self.in_macro() && c == '$' && matches!(next, Some('{' | '(')) {
            let kind = if next == Some('{') {
                ShellKind::Word
            } else {
                ShellKind::Command
            };
            self.closers
                .open_shell_kind(next.expect("checked opener"), kind);
            self.at_word_start = kind == ShellKind::Command;
            return ScanStep::ShellOpen(kind);
        }
        if self.shell_state
            && !self.in_macro()
            && let Some(kind) = self.shell_opener(c, next)
        {
            // A shell expansion outside a macro span
            // (`${...}`, `$(...)`, `<(...)`, `>(...)`,
            // an extglob or array group): a typed
            // frame, so its closer keeps token
            // adjacency (`${x}#`, `$(...)#` are token
            // text), its delimiters carry no brace
            // state, and its kind classifies the
            // contents in every scan. A `#` at a
            // command frame's start is a comment; in
            // word text it is pattern/operator text.
            self.shell_closers
                .open_shell_kind(next.expect("checked opener"), kind);
            self.at_word_start = kind == ShellKind::Command;
            return ScanStep::ShellOpen(kind);
        }
        if matches!(c, '{' | '(' | '}' | ')') {
            if self.in_macro() {
                if self.body {
                    self.closers.plain_or_shell(c);
                } else {
                    self.closers.plain_or_close(c);
                }
                // Macro syntax is not shell text: a
                // delimiter inside or closing a span
                // preserves word-start state, so a `#`
                // attached to the expansion
                // (`%{expand:x}#`) is token text in every
                // scan, as in the expanded reading.
            } else if self.in_shell_expansion() {
                let before = self.shell_closers.innermost_closer();
                let before_kind = self.shell_closers.innermost_shell_kind();
                self.shell_closers.plain_or_shell(c);
                // A subshell delimiter inside a command
                // expansion starts a word; the expansion's
                // own closer, and every brace, parameter,
                // pattern, or array delimiter, is token
                // text.
                self.at_word_start = before == Some(')')
                    && before_kind == Some(ShellKind::Command)
                    && matches!(c, '(' | ')')
                    && self.shell_closers.innermost_closer() == Some(')');
            } else {
                // Only the metacharacter delimiters start a
                // word outside a span: `(echo x)#` comments,
                // while `{`/`}` are token text (`echo }#`,
                // `{ echo x; }#` read as tokens, and a
                // following space still starts the word).
                self.at_word_start = matches!(c, '(' | ')');
            }
            return ScanStep::Delimiter;
        }
        // `=` and `,` are token text: a `#` attached after
        // them is token text, not a comment. Inside a
        // word-text expansion every character is word text.
        self.at_word_start = !self.in_word_text_expansion()
            && (c.is_whitespace()
                || matches!(c, ';' | '|' | '&' | '`' | '<' | '>')
                || (c == ':' && self.in_macro() && self.segment_toggled_off));
        self.ansi_pending = self.shell_state && c == '$' && next == Some('\'');
        ScanStep::Text
    }

    /// The frame kind a shell opener at `c`/`next` opens,
    /// when one stands there: `${`/extglob word text,
    /// `=(` array elements, `$(`/`<(`/`>(` command list.
    fn shell_opener(&self, c: char, next: Option<char>) -> Option<ShellKind> {
        match (c, next) {
            ('$', Some('{')) => Some(ShellKind::Word),
            ('!' | '+' | '*' | '?' | '@', Some('(')) => Some(ShellKind::Word),
            ('=', Some('(')) => Some(ShellKind::Array),
            ('$' | '<' | '>', Some('(')) => Some(ShellKind::Command),
            _ => None,
        }
    }
}

/// Macro-body coverage carried across spec lines: whether
/// the next line stands inside a suppressing macro body
/// opened on an earlier line — a `%define`/`%global` body
/// (an unclosed span in it, or its backslash continuation)
/// or a non-expanding invocation body (`%{lua:`, `%(...`,
/// `%{macro:args}`) — or inside an immediate-expansion
/// generator at spec level (`%{expand:`, `%{?cond:`,
/// `%{!?cond:`), whose body rpm expands inline as spec
/// structure. A covered (suppressing-body) line is macro
/// text, not spec structure: a `%changelog`, `%package`
/// or `%endif` spelled there mutates no section,
/// conditional or changelog state in any reader. A
/// generator body line is spec text and classifies and
/// mutates state normally; the condition on a conditional
/// generator is not evaluated, like `%if`, so its body
/// records fail-closed. Nesting composes by the innermost
/// body: a generator inside a suppressing body is stored
/// text, a non-expanding span inside a generator
/// suppresses its own body, and a definition inside a
/// generator stores its body. One tracker for
/// `parse_spec`, `extract_spec_version`, [`scan_spec_lines`],
/// the validator patch scan and the OBS meta reader, over
/// the shared `ScannerState`/`MacroClosers` span model, so
/// the readers cannot disagree about where a body ends or
/// which kind it is. The scan is the macro-body scan, so
/// shell and quote state inside a body reads as in every
/// other body scan: a quoted shell closer
/// (`echo ${x:-$(echo '}')}` inside a definition) does
/// not end the body early. A comment or `%dnl` line opens no
/// span (rpm rejects an unclosed macro spelled there
/// rather than continuing it), and a shell expansion left
/// open in a script section is shell text, not coverage.
/// Doc-hidden seam, like the scanner internals it wraps:
/// the stable surface over it is
/// [`SpecLine::macro_depth`].
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct MacroCoverage {
    closers: MacroClosers,
    /// The previous line was a `%define`/`%global` body line
    /// ending in a continuation backslash.
    continuation: bool,
}

/// Whether the text after a `%{` opener is an
/// immediate-expansion generator header: `expand:` or a
/// conditional `?cond:` / `!?cond:`, exact spellings like
/// rpm (`%{ expand:`, `%{EXPAND:` and `%{? cond:` are not
/// macro expansions at all, and `%{expand :` generates no
/// spec text). Every other braced invocation (`%{lua:`,
/// `%{macro:args}`) and every `%(...` shell span is
/// non-expanding: its body lines are arguments or code,
/// not spec structure.
fn is_generator_header(rest: &[char]) -> bool {
    if rest.starts_with(&['e', 'x', 'p', 'a', 'n', 'd', ':']) {
        return true;
    }
    let rest = match rest.first() {
        Some('!') => &rest[1..],
        _ => rest,
    };
    let Some(rest) = rest.strip_prefix(&['?']) else {
        return false;
    };
    let name_len = rest
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
        .count();
    name_len > 0 && rest.get(name_len) == Some(&':')
}

impl MacroCoverage {
    /// Macro span depth enclosing the next line: unclosed
    /// macro spans, generator and suppressing alike, plus
    /// one for a definition continuation.
    #[doc(hidden)]
    pub fn depth(&self) -> usize {
        self.closers.macro_frame_count() + usize::from(self.continuation)
    }

    /// Whether the next line is macro text: inside a
    /// suppressing body or a definition continuation. A
    /// generator body line is not covered; it is spec
    /// text at its [`MacroCoverage::depth`].
    #[doc(hidden)]
    pub fn covered(&self) -> bool {
        self.closers.suppressing_macro_frame_count() > 0 || self.continuation
    }

    /// Whether this line is only span punctuation: a
    /// macro opener header standing alone (`%{expand:`,
    /// `%{lua:`, `%(`) or the closer(s) of a span opened
    /// on an earlier line, each with at most a trailing
    /// comment. Free-text readers (list entries, the
    /// `%description` body) skip such a line: in the
    /// expanded spec it contributes no entry or prose.
    /// Call before [`MacroCoverage::observe`] for the
    /// line, while the closer still has its span.
    #[doc(hidden)]
    pub fn span_punctuation(&self, line: &str) -> bool {
        let trimmed = line.trim();
        let Some(first) = trimmed.split_whitespace().next() else {
            return false;
        };
        let rest = trimmed[first.len()..].trim_start();
        if !rest.is_empty() && !rest.starts_with('#') {
            return false;
        }
        if self.depth() > 0 && first.chars().all(|c| matches!(c, '}' | ')')) {
            return true;
        }
        (first.starts_with("%{") || first.starts_with("%("))
            && !first.contains(['}', ')'])
            && (first.ends_with(':') || first == "%(")
    }

    /// Feed one line: update the span stack and the
    /// definition-continuation state for the line after it.
    /// Call for every line, covered or not, in order.
    #[doc(hidden)]
    pub fn observe(&mut self, line: &str) {
        let was_continuation = self.continuation;
        let was_covered = self.covered();
        let trimmed = line.trim_start();
        let comment = !was_covered
            && (trimmed.starts_with('#')
                || parse_directive_line(line).is_some_and(|directive| directive.name == "dnl"));
        // A definition spelled inside a suppressing body
        // starts no body of its own: the span already
        // covers it, and the continuation flag must not
        // leak past the closing line. Inside a generator
        // it is a real definition and stores its body.
        let is_definition = !was_covered
            && parse_directive_line(line)
                .is_some_and(|directive| matches!(directive.name, "define" | "global"));
        if !comment {
            let chars: Vec<char> = line.chars().collect();
            let mut scanner = ScannerState::body(std::mem::take(&mut self.closers));
            let mut i = 0;
            while i < chars.len() {
                // Suppressing depth before this character:
                // the frame a generator opener is about to
                // open must not count against itself.
                let suppressing_before = scanner.suppressing_macro_depth();
                match scanner.step(chars[i], &chars[i + 1..], chars.get(i + 1).copied()) {
                    ScanStep::MacroOpen => {
                        // A generator header at spec level
                        // generates spec text; the same
                        // header inside a suppressing body, a
                        // definition line, or a definition
                        // continuation is stored text.
                        if chars.get(i + 1) == Some(&'{')
                            && !is_definition
                            && !was_continuation
                            && suppressing_before == 0
                            && is_generator_header(&chars[i + 2..])
                        {
                            scanner.mark_innermost_generator();
                        }
                        i += 1;
                    }
                    ScanStep::Comment => break,
                    ScanStep::PlainMacroOpen
                    | ScanStep::ShellOpen(_)
                    | ScanStep::EscapedPercent => i += 1,
                    _ => {}
                }
                i += 1;
            }
            self.closers = scanner.into_closers();
        }
        // A definition body continues while its lines end in
        // an unescaped backslash.
        let trailing_backslashes = line.chars().rev().take_while(|c| *c == '\\').count();
        self.continuation = (is_definition || was_continuation) && trailing_backslashes % 2 == 1;
    }
}

/// Read a `Source:`/`Patch:` definition line in every spelling
/// rpm accepts: bare, numbered, and macro-numbered, whitespace
/// before the colon included (`Patch0 :`, `Patch%{n} :`). One
/// reader for `parse_spec` entry collection and the patch scan,
/// so a definition one of them sees is a definition both see —
/// a macro number is unjudgeable, never invisible, and its file
/// stays referenced. The value is the first token after the
/// colon: a trailing continuation backslash or comment names
/// no part of the file. A colon inside the macro (`Patch%{?n:1}:`)
/// is not the tag colon. `None` when the line is not that tag's
/// definition (`Patchfoo:`, `Patch 1:`).
pub fn numbered_tag_definition<'a>(line: &'a str, tag: &str) -> Option<NumberedTagDefinition<'a>> {
    let rest = strip_tag_prefix(line, tag)?;
    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    let (digits, after) = rest.split_at(digits_len);
    if !after.starts_with('%') {
        // Bare or numbered: whitespace may precede the colon
        // (`Patch0 :`), nothing else may (`Patch 1:`,
        // `Patch %{n}:` — a macro number attaches to the tag).
        let value = after.trim_start().strip_prefix(':')?;
        return Some(NumberedTagDefinition {
            number: if digits.is_empty() {
                TagNumber::Bare
            } else {
                TagNumber::Numbered(digits)
            },
            value: definition_value(value),
        });
    }
    // Macro-numbered: one or more macro expansions attached to
    // the tag/digits, then whitespace and the tag colon. Junk
    // between the macro and the colon (`Patch%{n} junk:`) is a
    // shape rpm rejects, not a definition. A colon inside the
    // macro (`Patch%{?n:1}:`) is not the tag colon.
    let rest = consume_macro_number(after)?;
    let value = rest.trim_start().strip_prefix(':')?;
    Some(NumberedTagDefinition {
        number: TagNumber::Macro,
        value: definition_value(value),
    })
}

/// Consume one or more macro expansions attached to a tag name
/// or its digits (`Patch%{n}`, `Patch1%n`), returning the text
/// after them. `None` when a `%` opens nothing recognisable or
/// a braced expansion never closes: the shape is unjudgeable,
/// never guessed at. One reader for
/// [`numbered_tag_definition`] and [`parse_tag_line`], so the
/// two cannot disagree about a macro-numbered tag.
fn consume_macro_number(mut rest: &str) -> Option<&str> {
    while rest.starts_with('%') {
        if !rest[1..].starts_with(['{', '(']) {
            // Bare macro number (`Patch%n:`): the macro name
            // attaches to the tag like the braced form.
            let name_len = rest[1..]
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if name_len == 0 {
                return None;
            }
            rest = &rest[1 + name_len..];
            continue;
        }
        // `Patch%{?n:{2}}:` ends at the macro's own `}`,
        // not the brace group's: plain delimiters and
        // escapes follow the shared scanner-state model.
        let mut scanner = ScannerState::macro_only();
        let mut end = None;
        let chars: Vec<(usize, char)> = rest.char_indices().collect();
        let mut i = 0;
        while i < chars.len() {
            let (at, c) = chars[i];
            match scanner.step(c, &[], chars.get(i + 1).map(|(_, next)| *next)) {
                ScanStep::MacroOpen | ScanStep::EscapedPercent => i += 1,
                ScanStep::Delimiter if !scanner.in_macro() => {
                    end = Some(at + c.len_utf8());
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        rest = &rest[end?..];
    }
    Some(rest)
}
/// One preamble tag line, parsed generically: the tag name as
/// written, an optional `(qualifier)`, the number shape of a
/// numbered tag, and the raw value. The line-level counterpart
/// of [`SpecInfo`]: a lint-shaped consumer that judges every
/// tag line where it stands (line number, comment block above,
/// conditional context) reads tags through this instead of
/// re-deriving the tag grammar with its own regexes.
///
/// The value is the remainder after the colon, trimmed at both
/// ends, macros and any trailing comment left as written: it
/// is the raw text the line carries, not the judged value
/// [`parse_spec`] records (a comment-only value stays
/// `# comment` here and reads as present-but-empty there).
/// Judging the value is the consumer's rule, not the model's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagLine<'a> {
    /// The tag name as written (`BuildRequires`, `patch`):
    /// ASCII letters only, matched case-insensitively by
    /// [`TagLine::name_is`], like every tag read in this crate.
    pub name: &'a str,
    /// The `(qualifier)` attached to the name, without the
    /// parentheses (`Requires(post,pre):` is `Some("post,pre")`,
    /// `Summary(fr):` is `Some("fr")`); `None` when the line
    /// carries none. An empty qualifier (`Requires():`) is
    /// `Some("")`: present, and for the consumer to judge.
    pub qualifier: Option<&'a str>,
    /// The number attached to the name: bare, digits
    /// (`Patch0:`), or a macro expansion (`Patch%{n}:`) whose
    /// number cannot be judged here.
    pub number: TagNumber<'a>,
    /// The raw value after the colon, trimmed (see the type
    /// docs). Empty when the tag stands with no value.
    pub value: &'a str,
    /// Bytes of leading whitespace before the tag name. A
    /// consumer whose reference grammar anchors tags at column
    /// zero checks this instead of re-anchoring with a regex.
    pub indent: usize,
    /// Whether whitespace stands between the tag (name, number
    /// and qualifier) and the colon (`Name : foo`). rpm accepts
    /// the spelling; a consumer preserving a reference grammar
    /// that does not can refuse it on this flag.
    pub whitespace_before_colon: bool,
    /// Whether whitespace stands between the tag (name and
    /// number) and its qualifier (`Requires (post): foo`).
    /// rpm accepts the spelling, and `parse_spec` records the
    /// `Requires` form; a consumer preserving a reference
    /// grammar that does not can refuse it on this flag.
    /// Always `false` when the line carries no qualifier.
    pub whitespace_before_qualifier: bool,
}

impl TagLine<'_> {
    /// Whether the tag name is `tag`, case-insensitively.
    pub fn name_is(&self, tag: &str) -> bool {
        self.name.eq_ignore_ascii_case(tag)
    }
}

/// Parse one line as a preamble tag line, or `None` when it is
/// not one. The grammar is the one every tag reader in this
/// crate shares: leading whitespace, an ASCII-letter tag name,
/// an optional attached number (digits or a macro expansion),
/// an optional `(qualifier)` after the number — never before
/// it (`Requires(post)0:` is refused, like rpm) — with
/// optional whitespace before the qualifier
/// (`Requires (post):`) and before the colon, the colon, and
/// the value. Anything else — a comment, a
/// directive, prose with a colon later in the line
/// (`see https://example.com`), a suffixed name
/// (`Patchfoo:` is the tag `Patchfoo`, never `Patch`), junk
/// between the tag and the colon (`Patch 1:`) — is not a tag
/// line and returns `None`, never a guessed parse.
pub fn parse_tag_line(line: &str) -> Option<TagLine<'_>> {
    let indent = line.len() - line.trim_start().len();
    let rest = &line[indent..];
    let name_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
    if name_len == 0 {
        return None;
    }
    let (name, mut rest) = rest.split_at(name_len);
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (digits, after_digits) = rest.split_at(digits_len);
    rest = after_digits;
    let mut number = if digits.is_empty() {
        TagNumber::Bare
    } else {
        TagNumber::Numbered(digits)
    };
    if rest.starts_with('%') {
        rest = consume_macro_number(rest)?;
        number = TagNumber::Macro;
    }
    // Whitespace may stand before the qualifier
    // (`Requires (post):`, `Summary (fr):`): rpm accepts it
    // and `requires_value` already records the `Requires`
    // form, so the line model reads it too and records the
    // spelling. Without a qualifier the same whitespace is
    // the whitespace before the colon, judged below.
    let mut qualifier = None;
    let mut whitespace_before_qualifier = false;
    let after_whitespace = rest.trim_start();
    if let Some(after_paren) = after_whitespace.strip_prefix('(') {
        let (inside, after) = after_paren.split_once(')')?;
        qualifier = Some(inside);
        whitespace_before_qualifier = after_whitespace.len() != rest.len();
        rest = after;
    }
    // A number attached after the qualifier
    // (`Requires(post)0:`) is junk between the tag and the
    // colon, refused below, like rpm.
    let trimmed = rest.trim_start();
    let whitespace_before_colon = trimmed.len() != rest.len();
    let value = trimmed.strip_prefix(':')?;
    Some(TagLine {
        name,
        qualifier,
        number,
        value: value.trim(),
        indent,
        whitespace_before_colon,
        whitespace_before_qualifier,
    })
}

/// One `%directive` line: the directive word and the text
/// after it. The classification counterpart of
/// [`parse_tag_line`] for section headers, conditional
/// directives and parser directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectiveLine<'a> {
    /// The directive name without the `%` (`package`, `ifarch`,
    /// `define`): ASCII letters and underscores.
    pub name: &'a str,
    /// The directive token with the `%` (`%package`), the form
    /// [`is_spec_section_directive`],
    /// [`is_conditional_directive`] and [`is_parser_directive`]
    /// judge.
    pub token: &'a str,
    /// The text after the directive word, as written: empty,
    /// or starting with the whitespace that ended the word
    /// (`%package -n foo` rests at ` -n foo`).
    pub rest: &'a str,
    /// Bytes of leading whitespace before the `%`.
    pub indent: usize,
}

impl DirectiveLine<'_> {
    /// Whether this directive opens a spec section (see
    /// [`is_spec_section_directive`]).
    pub fn is_section(&self) -> bool {
        is_spec_section_directive(self.token)
    }

    /// The canonical lowercase section this directive opens
    /// (see [`spec_section_name`]), or `None` when it opens
    /// none. The `name` field keeps the spelling as written
    /// (`DESCRIPTION`); compare this, not `name`, for the
    /// section identity.
    pub fn section_name(&self) -> Option<&'static str> {
        spec_section_name(self.token)
    }

    /// Whether this directive is a conditional directive (see
    /// [`is_conditional_directive`]).
    pub fn is_conditional(&self) -> bool {
        is_conditional_directive(self.token)
    }

    /// Whether this directive is a parser directive (see
    /// [`is_parser_directive`]).
    pub fn is_parser(&self) -> bool {
        is_parser_directive(self.token)
    }
}

/// Parse one line as a `%directive` line, or `None` when it
/// is not one. The directive word ends at a word boundary:
/// whitespace or the end of the line must follow it, so a
/// longer macro name (`%files-foo`, `%define2`), a suffixed
/// token (`%files.foo`) and a parenthesised conditional
/// (`%if(0)`) are macro invocations, not directives, and a
/// macro-expansion statement (`%{...}`, `%(...)`) opens no
/// directive either.
pub fn parse_directive_line(line: &str) -> Option<DirectiveLine<'_>> {
    let indent = line.len() - line.trim_start().len();
    let rest = line[indent..].strip_prefix('%')?;
    let name_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphabetic() || *b == b'_')
        .count();
    if name_len == 0 {
        return None;
    }
    let (name, after) = rest.split_at(name_len);
    if !after.is_empty() && !after.starts_with(char::is_whitespace) {
        return None;
    }
    Some(DirectiveLine {
        name,
        token: &line[indent..indent + 1 + name_len],
        rest: after,
        indent,
    })
}

/// What one scanned spec line is, in context: a tag-shaped
/// line is a [`SpecLineKind::Tag`] only in a preamble, and
/// nothing after `%changelog` is classified past blank or
/// comment — the changelog prose is not spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecLineKind<'a> {
    /// An empty or whitespace-only line.
    Blank,
    /// A `#` comment line (after leading whitespace).
    Comment,
    /// A section header (`%package`, `%files`, `%changelog`).
    Section(DirectiveLine<'a>),
    /// A conditional directive (`%if`, `%else`, `%endif`).
    Conditional(DirectiveLine<'a>),
    /// A parser directive (`%define`, `%global`, `%undefine`,
    /// a build conditional, `%include`, `%dnl`).
    ParserDirective(DirectiveLine<'a>),
    /// Any other bare `%word` directive line (`%setup`,
    /// `%autosetup`). A macro invocation that is not a bare
    /// word — `%patch0 -p1`, `%attr(0644,root,root) /path`,
    /// `%{name}`, `%(echo hi)`, `%files-foo` — is not a
    /// directive line and classifies [`SpecLineKind::Other`].
    Directive(DirectiveLine<'a>),
    /// A preamble tag line (see [`parse_tag_line`]).
    /// Grammatical only: a generic number/qualifier shape
    /// (`Name(foo):`, `Name%{n}:`, `Patch0(foo):`) is a tag
    /// here even though [`parse_spec`] records no such tag.
    Tag(TagLine<'a>),
    /// Anything else: body text, prose, shell, a tag-shaped
    /// line outside a preamble, a macro invocation that is
    /// not a bare word, and every line inside a suppressing
    /// macro body opened on an earlier line (see
    /// [`SpecLine::macro_depth`]). A generator body line
    /// classifies by what it spells, like any spec line.
    Other,
}

/// One line of a spec, classified with its context: the
/// 1-based line number, the conditional nesting enclosing
/// it, and the section it stands in. The whole-file
/// counterpart of [`parse_tag_line`] /
/// [`parse_directive_line`] for a consumer that walks every
/// line where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecLine<'a> {
    /// The 1-based line number.
    pub number: usize,
    /// The line text, without its line ending.
    pub text: &'a str,
    /// The line's classification in context.
    pub kind: SpecLineKind<'a>,
    /// The `%if`-family nesting depth enclosing the line: a
    /// body line inside one block is 1, the `%if` / `%else` /
    /// `%endif` lines themselves stand at the outer depth.
    /// The condition is not evaluated; a guarded line is
    /// recorded as guarded, for the consumer to judge
    /// fail-closed.
    pub conditional_depth: usize,
    /// Whether the line stands in a preamble: the initial one
    /// or a `%package` subpackage preamble, where tag lines
    /// are tags.
    pub in_preamble: bool,
    /// The section the line stands in, by canonical
    /// lowercase name (`package`, `files`, `changelog`):
    /// a `%DESCRIPTION` header stands in
    /// `Some("description")`, the spelling as written stays
    /// on the header's [`DirectiveLine::name`]. `None` in
    /// the initial preamble. A section header line stands
    /// in the section it opens.
    pub section: Option<&'static str>,
    /// Macro span depth enclosing the line: unclosed
    /// `%{`/`%(` spans opened on earlier lines, plus one
    /// for a backslash-continued `%define`/`%global` body.
    /// Depth alone does not suppress: a line inside a
    /// suppressing body (a definition body or a
    /// non-expanding invocation body) is macro text, so it
    /// classifies [`SpecLineKind::Other`] and mutates no
    /// section, conditional or changelog state, whatever
    /// directive it spells; a line inside an
    /// immediate-expansion generator (`%{expand:`,
    /// `%{?cond:`, `%{!?cond:`) at spec level is spec
    /// text at its depth and classifies and mutates state
    /// normally. The line that opens a span stands at the
    /// outer depth.
    pub macro_depth: usize,
}

/// Scan a spec's text line by line, classifying each line
/// with its number, conditional depth, macro-body depth and
/// section context. The section, conditional and parser sets
/// are the ones [`parse_spec`] reads by — sections exact and
/// case-insensitive, conditional and parser directives
/// exact-case, like rpm — and a line inside a suppressing
/// macro body opened on an earlier line classifies
/// [`SpecLineKind::Other`] at its [`SpecLine::macro_depth`]
/// and mutates no state, in this scan and in `parse_spec`
/// alike, while a generator body line classifies and
/// mutates state normally at its depth. A [`SpecLineKind::Tag`] is a grammatical tag line
/// in a preamble, not a promise `parse_spec` records it: it
/// records the named tags, the numbered `Source:`/`Patch:`
/// definitions and the qualified `Requires:` family, so
/// `Name(foo):`, `Name%{n}:` and `Patch0(foo):` classify
/// `Tag` here and record nothing there. Scanning continues
/// past `%changelog` (line numbers stay true for the whole
/// file) but the prose after it classifies as
/// [`SpecLineKind::Other`], blank or comment only.
pub fn scan_spec_lines(text: &str) -> Vec<SpecLine<'_>> {
    let mut lines = Vec::new();
    let mut depth = 0usize;
    let mut in_preamble = true;
    let mut section: Option<&'static str> = None;
    let mut in_changelog = false;
    let mut coverage = MacroCoverage::default();
    for (index, text) in text.lines().enumerate() {
        let trimmed = text.trim_start();
        let directive = parse_directive_line(text);
        // Macro coverage at the line start: a covered line
        // is macro text and mutates no state below; a
        // generator body line stands at its depth and
        // classifies normally.
        let macro_depth = coverage.depth();
        let covered = coverage.covered();
        coverage.observe(text);
        // Conditional depth of the line itself: an opener
        // stands at the outer depth and deepens what follows,
        // `%else`/`%elif` stand at the outer depth of the
        // block they split, `%endif` closes before it stands.
        let mut line_depth = depth;
        if !covered
            && !in_changelog
            && let Some(directive) = directive
        {
            match directive.name {
                "if" | "ifarch" | "ifnarch" | "ifos" | "ifnos" => {
                    depth += 1;
                }
                "endif" => {
                    depth = depth.saturating_sub(1);
                    line_depth = depth;
                }
                "else" | "elif" | "elifarch" | "elifos" => {
                    line_depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        let kind = if covered {
            SpecLineKind::Other
        } else if trimmed.is_empty() {
            SpecLineKind::Blank
        } else if trimmed.starts_with('#') {
            SpecLineKind::Comment
        } else if in_changelog {
            SpecLineKind::Other
        } else if let Some(directive) = directive {
            if let Some(name) = directive.section_name() {
                section = Some(name);
                in_preamble = name == "package";
                if name == "changelog" {
                    in_changelog = true;
                }
                SpecLineKind::Section(directive)
            } else if directive.is_conditional() {
                SpecLineKind::Conditional(directive)
            } else if directive.is_parser() {
                SpecLineKind::ParserDirective(directive)
            } else {
                SpecLineKind::Directive(directive)
            }
        } else if in_preamble {
            match parse_tag_line(text) {
                Some(tag) => SpecLineKind::Tag(tag),
                None => SpecLineKind::Other,
            }
        } else {
            SpecLineKind::Other
        };
        lines.push(SpecLine {
            number: index + 1,
            text,
            kind,
            conditional_depth: line_depth,
            in_preamble,
            section,
            macro_depth,
        });
    }
    lines
}

/// `Requires:` / `BuildRequires:`, with an optional
/// `(qualifier)`, whitespace before the colon allowed like
/// every other tag, and a trailing comment naming no
/// requirement (`BuildRequires: foo # rust-packaging`).
fn requires_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let rest = strip_tag_prefix(line, tag)?.trim_start();
    let rest = if let Some(rest) = rest.strip_prefix('(') {
        let (_, after) = rest.split_once(')')?;
        after
    } else {
        rest
    };
    let value = colon_value(rest)?;
    // The comment starts at the first `#` that begins a
    // token; a `#` inside a token (`foo#bar`) is value text
    // and does not hide the comment after it.
    let value = match value
        .char_indices()
        .find(|(at, c)| *c == '#' && (*at == 0 || value[..*at].ends_with(char::is_whitespace)))
    {
        Some((at, _)) => value[..at].trim_end(),
        None => value,
    };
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
pub fn glob_match(pattern: &str, text: &str) -> bool {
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
/// expanded matcher uses (`expand_known_macros` with nothing
/// pinned), so the two agree on the same entry/file pair and differ
/// only in the pinning: the expanded matcher expands `%{name}`/
/// `%{version}` to the spec's values, this one wildcards them.
pub fn source_value_matches(value: &str, file: &str) -> bool {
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
pub fn expand_source_value(value: &str, name: Option<&str>, version: Option<&str>) -> String {
    expand_known_macros(value, name, version).replace(ESCAPED_PERCENT, "%")
}

/// Whether a `Source:`/`Patch:` value still carries a macro the spec
/// cannot resolve after expansion: an escaped `%%{...}` is a literal
/// `%{...}`, not an unresolved macro, so the check runs on the
/// expansion before the escaped percent is restored.
pub fn has_unresolved_macro(value: &str, name: Option<&str>, version: Option<&str>) -> bool {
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
pub fn source_value_matches_expanded(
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
pub const TARBALL_SUFFIXES: &[&str] = &[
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
#[doc(hidden)]
pub fn resolves_via_obscpio(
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
    fn macro_closers_count_plain_openers_on_ancestor_frames() {
        // Feed a span the way the scans do and report whether
        // it has ended.
        fn span_ended(text: &str) -> bool {
            let mut closers = MacroClosers::default();
            let mut chars = text.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '%' && matches!(chars.peek(), Some('{' | '(')) {
                    closers.open_macro(chars.next().expect("peeked opener"));
                } else {
                    closers.plain_or_close(c);
                }
            }
            closers.is_empty()
        }
        // A plain opener matching an ancestor delimiter
        // extends that frame: the closer after `foo`
        // balances the plain opener, not the conditional.
        assert!(!span_ended("%{?with_x:%(echo {)foo}"));
        assert!(span_ended("%{?with_x:%(echo {)foo}%{P:0}}"));
        // Two plain openers need both closers.
        assert!(!span_ended("%{?with_x:%(echo {{)foo}}"));
        assert!(span_ended("%{?with_x:%(echo {{)foo}}%{P:0}}"));
        // The mirror: a plain `(` inside `%{}` nested in
        // `%()` extends the paren frame.
        assert!(!span_ended("%(echo %{?with_x:(}foo)"));
        assert!(span_ended("%(echo %{?with_x:(}foo))"));
        // Cross-type plain text with no matching ancestor
        // extends nothing.
        assert!(span_ended("%(echo {)"));
        assert!(!span_ended("%{?with_x:(foo)"));
        assert!(span_ended("%{?with_x:(foo)%{P:0}}"));
        assert!(span_ended("%{?with_x:%(echo })}"));
        // A plain brace group inside the macro number does
        // not end it early.
        assert!(!span_ended("%{?n:{2}"));
        assert!(span_ended("%{?n:{2}}"));
    }

    #[test]
    fn macro_closers_shell_frames_never_bury_a_macro_closer() {
        // Feed a macro body the way the body scan does
        // and report whether it has ended.
        fn body_ended(text: &str) -> bool {
            let mut closers = MacroClosers::default();
            let mut chars = text.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    '%' if matches!(chars.peek(), Some('{' | '(')) => {
                        closers.open_macro(chars.next().expect("peeked opener"));
                    }
                    '$' if matches!(chars.peek(), Some('{' | '(')) => {
                        closers.open_shell(chars.next().expect("peeked opener"));
                    }
                    _ => closers.plain_or_shell(c),
                }
            }
            closers.is_empty()
        }
        // A plain opener matching an ancestor macro frame
        // extends it, in a define body as in a span.
        assert!(!body_ended("%{?with_x:%(echo {)foo}"));
        assert!(body_ended("%{?with_x:%(echo {)foo}bar}"));
        assert!(body_ended("%(echo %{?with_x:(}foo))"));
        // A plain opener with no matching ancestor opens a
        // shell frame, and the macro closer under it still
        // closes the macro.
        assert!(body_ended("%(echo {)"));
        assert!(body_ended("%{?with_x:(}foo}"));
        // Shell expansions and groups inside the body keep
        // it open until their own closers and the macro's.
        assert!(!body_ended("%{expand:${HOME}"));
        assert!(body_ended("%{expand:${HOME}}"));
        assert!(!body_ended("%{expand:{ echo; }"));
        assert!(body_ended("%{expand:{ echo; }}"));
        assert!(!body_ended("%{expand:{a,b}"));
        assert!(body_ended("%{expand:{a,b}}"));
        assert!(!body_ended("%{expand:(echo hi)"));
        assert!(body_ended("%{expand:(echo hi)}"));
        assert!(!body_ended("%{expand:$((1 + 2))"));
        assert!(body_ended("%{expand:$((1 + 2))}"));
        // A `}` inside a nested command substitution closes
        // the shell expansion it balances, not the macro.
        assert!(!body_ended("%{expand:${x:-$(echo }"));
        assert!(body_ended("%{expand:${x:-$(echo })}}"));
        // A shell opener matching an ancestor macro frame
        // increments that frame like a plain opener, even
        // with a cross-type macro nested inside it: the
        // shell closer balances the ancestor depth, never
        // a buried shell frame (rpm 4.20.1 ends each span).
        assert!(body_ended("%{expand:${x:-%(echo })}"));
        assert!(body_ended("%(echo $(echo %{expand:)})"));
        assert!(body_ended("%{?with_x:${y:-%(echo })}"));
        // A shell opener with no matching macro ancestor
        // still opens a shell frame of its own.
        assert!(!body_ended("%(echo ${HOME}"));
        assert!(body_ended("%(echo ${HOME})"));
        assert!(!body_ended("%{expand:$(echo hi)"));
        assert!(body_ended("%{expand:$(echo hi)}"));
    }

    #[test]
    fn parse_spec_reads_source_and_patch_lists() {
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\n%description\nFoo.\n%sourcelist\nextra.tar.gz\n%patchlist\nfix.patch\n# a comment\nother.patch\n%prep\n%autosetup\n",
        );
        assert_eq!(info.sources, ["foo-1.0.tar.gz", "extra.tar.gz"]);
        assert_eq!(info.patches, ["fix.patch", "other.patch"]);
    }

    #[test]
    fn parse_spec_reads_whitespace_before_the_colon() {
        // rpm allows whitespace before the colon on every tag
        // form: plain, numbered, and qualified alike.
        let info = parse_spec(
            "Name : foo\nVersion : 1.0\nLicense : GPL-3.0-only\nSource0 : foo-1.0.tar.gz\nPatch0 : fix.patch\nBuildRequires : pkgconfig\nRequires(post) : /bin/sh\n",
        );
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.version.as_deref(), Some("1.0"));
        assert_eq!(info.license.as_deref(), Some("GPL-3.0-only"));
        assert_eq!(info.source0.as_deref(), Some("foo-1.0.tar.gz"));
        assert_eq!(info.sources, ["foo-1.0.tar.gz"]);
        assert_eq!(info.patches, ["fix.patch"]);
        assert_eq!(info.build_requires, ["pkgconfig"]);
        assert_eq!(info.requires, ["/bin/sh"]);
    }

    #[test]
    fn parse_spec_reads_macro_numbered_definitions() {
        // The number is a macro expansion, so it cannot be
        // numbered here, but the definition still references its
        // file: sources/patches carry the value like the numbered
        // spellings, whitespace before the colon included, and a
        // colon inside the macro is not the tag colon.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\nSource0: foo-1.0.tar.gz\nSource%{n}: extra.tar.gz\nSource1%{n} : other.tar.gz\nPatch%{n}: fix.patch\nPatch1%{?n:1}: other.patch\nPatch%{?n:{2}}: braced.patch\nPatch%{?n:%(echo {)2}}: ancestor.patch\n",
        );
        assert_eq!(
            info.sources,
            ["foo-1.0.tar.gz", "extra.tar.gz", "other.tar.gz"]
        );
        // A plain brace group inside the macro number does not
        // end the macro early: rpm counts plain braces inside
        // `%{}`, so the definition still references its file.
        assert_eq!(
            info.patches,
            ["fix.patch", "other.patch", "braced.patch", "ancestor.patch"]
        );
    }

    #[test]
    fn parse_spec_list_sections_skip_directives() {
        // Conditional and macro directives inside a list section
        // are not entries; the entries under a condition still
        // count, and a trigger scriptlet ends the list.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%description\nFoo.\n%sourcelist\n%if 0%{?suse_version}\nextra.tar.gz\n%else\nother.tar.gz\n%endif\n%patchlist\n%define fix fix.patch\nfix.patch\n%include patches.inc\n%triggerin -- bar\nnot-a-patch.patch\n%prep\n%autosetup\n",
        );
        assert_eq!(info.sources, ["extra.tar.gz", "other.tar.gz"]);
        assert_eq!(info.patches, ["fix.patch"]);
        for section in [
            "%triggerin",
            "%triggerun",
            "%triggerpostun",
            "%triggerprein",
            "%preuntrans",
            "%postuntrans",
            "%trigger",
            "%sepolicy",
            "%end",
        ] {
            let info = parse_spec(&format!(
                "Name: foo\nVersion: 1.0\n%sourcelist\nextra.tar.gz\n{section} -- bar\nnot-a-source.tar.gz\n"
            ));
            assert_eq!(info.sources, ["extra.tar.gz"], "{section} ends %sourcelist");
        }
        // Parser directives inside a list are not entries: %dnl
        // discards its line, %undefine/%bcond_with name no file.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%sourcelist\n%dnl extra.tar.gz\nextra.tar.gz\n%patchlist\n%undefine fix\n%bcond_with fix\nfix.patch\n%prep\n%autosetup\n",
        );
        assert_eq!(info.sources, ["extra.tar.gz"]);
        assert_eq!(info.patches, ["fix.patch"]);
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
    fn comment_only_tag_values_read_as_empty_everywhere() {
        // One rule at the shared tag reader: a value that is
        // only a comment names nothing, for every tag reader.
        let info = parse_spec(
            "Name: # foo\nVersion: # 1.0\nLicense: # GPL\nURL: # https://example.com\nSource0: # foo.tar.gz\nPatch0: # fix.patch\nProvides: # foo\n",
        );
        assert_eq!(info.name, None);
        assert_eq!(info.version, None);
        assert_eq!(info.version_raw, None);
        assert_eq!(info.license, None);
        assert_eq!(info.url, None);
        assert!(info.urls.is_empty());
        assert_eq!(info.source0, None);
        assert_eq!(info.patches, [""]);
        assert_eq!(info.provides, [""]);
        assert_eq!(extract_spec_version("Version: # 1.0\n"), None);
        // The empty-first rule serves the extractor too: an
        // empty or comment-only first Version: is the version
        // the spec carries, a later real tag does not hide it.
        assert_eq!(
            extract_spec_version("Name: foo\nVersion:\nVersion: 1.0\n"),
            None
        );
        assert_eq!(extract_spec_version("Version: # 1.0\nVersion: 2.0\n"), None);
        // A `#` inside a value is value text, not a comment:
        // a URL fragment, a C# summary, and a trailing comment
        // after a real token all keep their value.
        let info =
            parse_spec("Name: foo\nVersion: 1.0 # comment\nURL: https://example.com/#frag\n");
        assert_eq!(info.version.as_deref(), Some("1.0"));
        assert_eq!(info.url.as_deref(), Some("https://example.com/#frag"));
        assert_eq!(
            spec_tag("Summary: C# tools", "Summary").as_deref(),
            Some("C# tools")
        );
        assert_eq!(spec_tag("Summary: # real", "Summary").as_deref(), Some(""));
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
    fn parse_spec_conditional_closing_after_description_does_not_leak() {
        // A `%if` around a subpackage can close after its
        // `%description` text: the `%endif` in the section body
        // still closes the block, so the next subpackage's
        // unconditional `Requires:` is plain, not guarded. The
        // mirror shape counts too: a `%if` opened in a section
        // body guards the subpackage preamble inside it.
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\n%if %{with bar}\n%package bar\nSummary: bar\n%description bar\nBar text.\n%endif\n%package baz\nSummary: baz\nRequires: bar\n",
        );
        assert_eq!(info.requires, ["bar"]);
        assert_eq!(info.requires_conditional, [false]);
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\n%description\nFoo text.\n%if %{with bar}\n%package bar\nSummary: bar\nRequires: bar\n%endif\n%package baz\nSummary: baz\nRequires: baz\n",
        );
        assert_eq!(info.requires, ["bar", "baz"]);
        assert_eq!(info.requires_conditional, [true, false]);
        // A close in a `%files` body counts the same way.
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\n%if %{with bar}\n%package bar\nSummary: bar\n%files bar\n%{_docdir}/foo\n%endif\n%package baz\nSummary: baz\nRequires: bar\n",
        );
        assert_eq!(info.requires, ["bar"]);
        assert_eq!(info.requires_conditional, [false]);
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
    fn numbered_tag_definitions_parse() {
        let definition = numbered_tag_definition("Source12: foo.tar.gz", "Source").unwrap();
        assert!(matches!(definition.number, TagNumber::Numbered("12")));
        assert_eq!(definition.value, "foo.tar.gz");
        let definition = numbered_tag_definition("Source: foo.tar.gz", "Source").unwrap();
        assert!(matches!(definition.number, TagNumber::Bare));
        assert_eq!(definition.value, "foo.tar.gz");
        let definition = numbered_tag_definition("Patch0: a.patch", "Patch").unwrap();
        assert!(matches!(definition.number, TagNumber::Numbered("0")));
        assert_eq!(definition.value, "a.patch");
        let definition = numbered_tag_definition("Patch%{n}: a.patch", "Patch").unwrap();
        assert!(matches!(definition.number, TagNumber::Macro));
        assert_eq!(definition.value, "a.patch");
        let definition = numbered_tag_definition("Patch0: a.patch \\", "Patch").unwrap();
        assert_eq!(definition.value, "a.patch");
        let definition = numbered_tag_definition("Patch%{n}: a.patch # fix", "Patch").unwrap();
        assert_eq!(definition.value, "a.patch");
        assert!(numbered_tag_definition("Patchfoo: a.patch", "Patch").is_none());
        assert!(numbered_tag_definition("Patch 1: a.patch", "Patch").is_none());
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

    #[test]
    fn tag_line_parses_the_tag_grammar() {
        let tag = parse_tag_line("Name: foo").unwrap();
        assert!(tag.name_is("name"));
        assert_eq!(tag.qualifier, None);
        assert_eq!(tag.number, TagNumber::Bare);
        assert_eq!(tag.value, "foo");
        assert_eq!(tag.indent, 0);
        assert!(!tag.whitespace_before_colon);

        // Indent and whitespace before the colon are recorded,
        // not normalised away.
        let tag = parse_tag_line("  Name : foo bar ").unwrap();
        assert_eq!(tag.indent, 2);
        assert!(tag.whitespace_before_colon);
        assert_eq!(tag.value, "foo bar");

        // Numbered, macro-numbered and qualified shapes.
        let tag = parse_tag_line("Patch12: fix.patch # comment").unwrap();
        assert_eq!(tag.number, TagNumber::Numbered("12"));
        assert_eq!(tag.value, "fix.patch # comment");
        let tag = parse_tag_line("Patch%{?n:1}: fix.patch").unwrap();
        assert_eq!(tag.number, TagNumber::Macro);
        assert_eq!(tag.value, "fix.patch");
        let tag = parse_tag_line("Requires(post,pre): foo").unwrap();
        assert_eq!(tag.qualifier, Some("post,pre"));
        assert_eq!(tag.value, "foo");
        let tag = parse_tag_line("Summary(fr): Bonjour").unwrap();
        assert_eq!(tag.qualifier, Some("fr"));
        // An empty qualifier and an empty value are present
        // shapes for the consumer to judge, not parse failures.
        let tag = parse_tag_line("Requires():").unwrap();
        assert_eq!(tag.qualifier, Some(""));
        assert_eq!(tag.value, "");
        // A comment-only value stays raw here; `parse_spec`
        // reads the same line as present-but-empty.
        let tag = parse_tag_line("License: # none").unwrap();
        assert_eq!(tag.value, "# none");
    }

    #[test]
    fn tag_line_refuses_non_tag_shapes() {
        for line in [
            "",
            "# Name: foo",
            "%define name foo",
            "see https://example.com",
            "Patch 1: fix.patch",
            "Patch%{n} junk: fix.patch",
            "Patch%{n: fix.patch",
            "Requires(post: foo",
            "Name foo",
            "foo-bar: baz",
            "1Name: foo",
        ] {
            assert_eq!(parse_tag_line(line), None, "{line:?}");
        }
        // A suffixed name is its own tag, never the prefix tag.
        let tag = parse_tag_line("Patchfoo: fix.patch").unwrap();
        assert!(tag.name_is("Patchfoo"));
        assert!(!tag.name_is("Patch"));
    }

    #[test]
    fn directive_line_requires_a_word_boundary() {
        let directive = parse_directive_line("%package -n foo").unwrap();
        assert_eq!(directive.name, "package");
        assert_eq!(directive.token, "%package");
        assert_eq!(directive.rest, " -n foo");
        assert_eq!(directive.indent, 0);
        assert!(directive.is_section());
        assert!(
            parse_directive_line("%ifarch x86_64")
                .unwrap()
                .is_conditional()
        );
        assert!(parse_directive_line("  %define x y").unwrap().is_parser());
        assert_eq!(parse_directive_line("  %define x y").unwrap().indent, 2);
        for line in [
            "",
            "Name: foo",
            "%{name}",
            "%(echo hi)",
            "%files-foo",
            "%define2 x y",
            "%files.foo",
            "%if(0)",
            "%",
        ] {
            assert_eq!(parse_directive_line(line), None, "{line:?}");
        }
    }

    #[test]
    fn scan_spec_lines_classifies_with_context() {
        let text = "# leading comment
Name: foo
%if 0%{?suse_version}
Patch0: fix.patch
%else
Patch1: other.patch
%endif
%description
Name: prose, not a tag
%package devel
Summary: devel files
%files devel
/usr/share/foo
%changelog
* Mon Jan 01 2024 Someone <s@example.com> - 1.0-1
- Patch0: changelog prose
%if mentioned in prose
";
        let lines = scan_spec_lines(text);
        assert_eq!(lines.len(), 17);
        assert_eq!(lines[0].number, 1);
        assert_eq!(lines[0].kind, SpecLineKind::Comment);
        assert!(matches!(lines[1].kind, SpecLineKind::Tag(tag) if tag.name_is("Name")));
        assert!(lines[1].in_preamble);
        assert_eq!(lines[1].section, None);
        // The opener stands at the outer depth, its body inside.
        assert!(matches!(lines[2].kind, SpecLineKind::Conditional(_)));
        assert_eq!(lines[2].conditional_depth, 0);
        assert_eq!(lines[3].conditional_depth, 1);
        assert!(matches!(
            lines[3].kind,
            SpecLineKind::Tag(tag) if tag.number == TagNumber::Numbered("0")
        ));
        assert_eq!(lines[4].conditional_depth, 0);
        assert_eq!(lines[5].conditional_depth, 1);
        assert_eq!(lines[6].conditional_depth, 0);
        // A tag-shaped line in `%description` prose is not a tag.
        assert!(matches!(lines[7].kind, SpecLineKind::Section(_)));
        assert_eq!(lines[8].kind, SpecLineKind::Other);
        assert!(!lines[8].in_preamble);
        assert_eq!(lines[8].section, Some("description"));
        // `%package` opens a new preamble.
        assert!(lines[10].in_preamble);
        assert!(matches!(lines[10].kind, SpecLineKind::Tag(tag) if tag.name_is("Summary")));
        assert_eq!(lines[11].section, Some("files"));
        assert_eq!(lines[12].kind, SpecLineKind::Other);
        // Changelog prose classifies as nothing, and a `%if`
        // mentioned there opens no conditional block.
        assert_eq!(lines[13].section, Some("changelog"));
        assert_eq!(lines[15].kind, SpecLineKind::Other);
        assert_eq!(lines[16].kind, SpecLineKind::Other);
        assert_eq!(lines[16].conditional_depth, 0);
    }

    #[test]
    fn scan_macro_body_lines_do_not_mutate_state() {
        // A directive spelled inside a multiline macro body is
        // macro text, not a section: the lines after the body
        // keep the context they had before it.
        let lines =
            scan_spec_lines("%define body %{expand:\n%changelog\n}\nName: foo\nPatch0: a.patch\n");
        assert_eq!(lines[0].macro_depth, 0);
        assert_eq!(lines[1].kind, SpecLineKind::Other);
        assert_eq!(lines[1].macro_depth, 1);
        assert_eq!(lines[2].macro_depth, 1);
        assert_eq!(lines[3].macro_depth, 0);
        assert!(matches!(lines[3].kind, SpecLineKind::Tag(tag) if tag.name_is("Name")));
        assert!(lines[3].in_preamble);
        assert_eq!(lines[3].section, None);
        assert!(matches!(
            lines[4].kind,
            SpecLineKind::Tag(tag) if tag.name_is("Patch")
        ));

        // A `%if` / `%package` inside the body opens no
        // conditional and no preamble.
        let lines = scan_spec_lines("%define body %{expand:\n%if 1\n%package sub\n}\nName: foo\n");
        assert_eq!(lines[1].kind, SpecLineKind::Other);
        assert_eq!(lines[2].kind, SpecLineKind::Other);
        assert_eq!(lines[4].conditional_depth, 0);
        assert!(lines[4].in_preamble);
        assert_eq!(lines[4].section, None);

        // A `%endif` inside the body closes no real outer
        // `%if`: the guarded line stays guarded and the real
        // `%endif` is the one that closes.
        let lines = scan_spec_lines(
            "%if 1\n%define body %{expand:\n%endif\n}\nRequires: bar\n%endif\nRequires: baz\n",
        );
        assert_eq!(lines[2].kind, SpecLineKind::Other);
        assert_eq!(lines[4].conditional_depth, 1);
        assert!(matches!(lines[5].kind, SpecLineKind::Conditional(_)));
        assert_eq!(lines[6].conditional_depth, 0);

        // A backslash-continued definition body is macro text
        // the same way.
        let lines = scan_spec_lines("%define body \\\n%changelog\nRequires: bar\n");
        assert_eq!(lines[1].kind, SpecLineKind::Other);
        assert_eq!(lines[1].macro_depth, 1);
        assert_eq!(lines[2].macro_depth, 0);
        assert!(matches!(
            lines[2].kind,
            SpecLineKind::Tag(tag) if tag.name_is("Requires")
        ));
        assert!(lines[2].in_preamble);
        assert_eq!(lines[2].section, None);
    }

    #[test]
    fn scan_comment_and_escaped_percent_open_no_macro_body() {
        // A comment or `%dnl` line opens no span, and `%%` is
        // a literal percent: the following line classifies
        // normally. (rpm rejects an unclosed macro spelled in
        // a comment rather than continuing it.)
        let lines = scan_spec_lines(
            "# %{expand:\nName: foo\n%dnl %{expand:\nVersion: 1.0\n%define x %%{expand:\nRelease: 1\n",
        );
        assert!(matches!(lines[1].kind, SpecLineKind::Tag(tag) if tag.name_is("Name")));
        assert_eq!(lines[1].macro_depth, 0);
        assert!(matches!(lines[3].kind, SpecLineKind::Tag(tag) if tag.name_is("Version")));
        assert!(matches!(lines[5].kind, SpecLineKind::Tag(tag) if tag.name_is("Release")));
        assert_eq!(lines[5].macro_depth, 0);
    }

    #[test]
    fn section_classification_is_exact_and_case_insensitive() {
        // rpm section names are case-insensitive; a token that
        // merely starts with one opens no section.
        for token in [
            "%DESCRIPTION",
            "%Package",
            "%Files",
            "%CHANGELOG",
            "%PREP",
            "%SOURCELIST",
            "%FILETRIGGERIN",
            "%GENERATE_BUILDREQUIRES",
            "%filetrigger",
            "%filetriggerun",
            "%transfiletriggerpostun",
        ] {
            assert!(is_spec_section_directive(token), "{token}");
        }
        for token in [
            "%filetriggerfoo",
            "%filetrigger-foo",
            "%preparation",
            "%checks",
        ] {
            assert!(!is_spec_section_directive(token), "{token}");
        }
        // The promoted helper and the line scan agree on the
        // same token.
        assert_eq!(parse_directive_line("%filetrigger-foo"), None);
        // Parser and conditional directives stay exact-case,
        // like rpm: `%IF` / `%DEFINE` are no conditional or
        // parser directive.
        assert!(!is_conditional_directive("%IF"));
        assert!(!is_parser_directive("%DEFINE"));
        // The canonical name is the comparison surface.
        assert_eq!(spec_section_name("%Package"), Some("package"));
        assert_eq!(spec_section_name("%filetriggerfoo"), None);
        assert_eq!(spec_section_name("package"), None);
        let lines = scan_spec_lines("%IF 1\n%DEFINE x y\n");
        assert!(matches!(lines[0].kind, SpecLineKind::Directive(_)));
        assert!(matches!(lines[1].kind, SpecLineKind::Directive(_)));

        let lines = scan_spec_lines(
            "Name: foo\n%DESCRIPTION\nName: prose\n%Package devel\nSummary: devel\n%CHANGELOG\n* Mon Jan 01 2024 A <a@b> - 1.0-1\nPatch0: prose.patch\n",
        );
        assert!(matches!(lines[1].kind, SpecLineKind::Section(_)));
        // The section is canonical lowercase; the spelling
        // as written stays on the directive.
        assert_eq!(lines[1].section, Some("description"));
        assert_eq!(lines[2].kind, SpecLineKind::Other);
        assert!(!lines[2].in_preamble);
        assert!(matches!(lines[3].kind, SpecLineKind::Section(_)));
        assert!(lines[4].in_preamble);
        assert!(matches!(
            lines[4].kind,
            SpecLineKind::Tag(tag) if tag.name_is("Summary")
        ));
        assert!(matches!(lines[5].kind, SpecLineKind::Section(_)));
        assert_eq!(lines[7].kind, SpecLineKind::Other);

        // `parse_spec` and `extract_spec_version` read the
        // same section set: a `Requires:` under `%DESCRIPTION`
        // is prose, `%Package` reopens a preamble, and
        // `%CHANGELOG` stops collection.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%DESCRIPTION\nRequires: prose\n%Package devel\nRequires: real\n%CHANGELOG\nRequires: changelog\n",
        );
        assert_eq!(info.requires, ["real"]);
        assert!(info.has_changelog);
        assert_eq!(info.subpackages, ["foo-devel"]);
        assert_eq!(
            extract_spec_version("%DESCRIPTION\nVersion: 9.9\n%Package devel\nVersion: 1.0\n"),
            Some("1.0".to_string())
        );
        assert_eq!(extract_spec_version("%CHANGELOG\nVersion: 9.9\n"), None);
    }

    #[test]
    fn parse_spec_macro_body_lines_do_not_mutate_state() {
        let info = parse_spec(
            "%define body %{expand:\n%changelog\n%package sub\n}\nName: foo\nVersion: 1.0\nPatch0: a.patch\n",
        );
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.version.as_deref(), Some("1.0"));
        assert_eq!(info.patches, ["a.patch"]);
        assert!(!info.has_changelog);
        assert!(info.subpackages.is_empty());
        assert_eq!(
            extract_spec_version("%define body %{expand:\n%changelog\n}\nVersion: 1.0\n"),
            Some("1.0".to_string())
        );
    }

    #[test]
    fn immediate_expansion_bodies_are_spec_text() {
        // A bare `%{expand:` at spec level expands inline:
        // its body lines are spec structure in rpm (rpmspec
        // 4.20.1 creates foo-sub from this shape), so they
        // classify and mutate state normally, at the span
        // depth that encloses them.
        let text = "Name: foo\n%{expand:\n%package sub\nSummary: sub\n}\n";
        let lines = scan_spec_lines(text);
        assert!(matches!(lines[2].kind, SpecLineKind::Section(_)));
        assert_eq!(lines[2].macro_depth, 1);
        assert_eq!(lines[2].section, Some("package"));
        assert!(lines[2].in_preamble);
        assert!(matches!(lines[3].kind, SpecLineKind::Tag(tag) if tag.name_is("Summary")));
        assert_eq!(lines[3].macro_depth, 1);
        assert_eq!(parse_spec(text).subpackages, ["foo-sub"]);

        // The conditional forms generate the same way, in
        // both polarities; the condition is not evaluated,
        // like `%if`, so the body records fail-closed.
        for opener in ["%{?with_sub:", "%{!?without_sub:"] {
            let text = format!("Name: foo\n{opener}\n%package sub\nSummary: sub\n}}\n");
            assert_eq!(parse_spec(&text).subpackages, ["foo-sub"], "{opener}");
            let lines = scan_spec_lines(&text);
            assert!(
                matches!(lines[2].kind, SpecLineKind::Section(_)),
                "{opener}"
            );
        }

        // A `%changelog` generated in the preamble starts
        // the changelog: collection stops there and the
        // `Patch1:` after the span is changelog prose.
        let info = parse_spec("Name: foo\n%{expand:\n%changelog\n}\nPatch1: lost.patch\n");
        assert!(info.has_changelog);
        assert!(info.patches.is_empty());
        // A generated `Version:` is the version, and a
        // generated tag records like any preamble tag.
        assert_eq!(
            extract_spec_version("%{expand:\nVersion: 2.0\n}\n"),
            Some("2.0".to_string())
        );
        let info = parse_spec("Name: foo\n%{expand:\nRequires: bar\n}\n");
        assert_eq!(info.requires, ["bar"]);

        // List entries generated inside a span record; the
        // opener and closer lines are span punctuation, not
        // entries.
        let info = parse_spec(
            "Name: foo\n%sourcelist\n%{expand:\nfoo.tar.gz\n}\n%patchlist\n%{?with_patches:\nfix.patch\n}\n",
        );
        assert_eq!(info.sources, ["foo.tar.gz"]);
        assert_eq!(info.patches, ["fix.patch"]);

        // A generator inside a generator still generates,
        // and a conditional block inside one still guards.
        let info =
            parse_spec("Name: foo\n%{expand:\n%{expand:\n%package sub\nSummary: sub\n}\n}\n");
        assert_eq!(info.subpackages, ["foo-sub"]);
        let lines = scan_spec_lines("%{expand:\n%if 1\nRequires: bar\n%endif\n}\n");
        assert!(matches!(lines[1].kind, SpecLineKind::Conditional(_)));
        assert_eq!(lines[2].conditional_depth, 1);
        assert_eq!(lines[3].conditional_depth, 0);
    }

    #[test]
    fn non_expanding_bodies_stay_macro_text() {
        // A definition body stores its expand span: the
        // `%package` inside is macro text, not a subpackage.
        let info = parse_spec("Name: foo\n%define body %{expand:\n%package sub\n}\n");
        assert!(info.subpackages.is_empty());

        // A bare non-expanding invocation body is not spec
        // text either: lua code, a shell command, and a
        // macro's arguments generate nothing by standing
        // there, so a `%package` spelled in one opens
        // nothing.
        for (opener, closer) in [("%{lua:", "}"), ("%(echo hi", ")"), ("%{gen:", "}")] {
            let text = format!("Name: foo\n{opener}\n%package sub\n{closer}\n");
            assert!(parse_spec(&text).subpackages.is_empty(), "{opener}");
            let lines = scan_spec_lines(&text);
            assert_eq!(lines[2].kind, SpecLineKind::Other, "{opener}");
            assert_eq!(lines[2].macro_depth, 1, "{opener}");
            assert_eq!(lines[2].section, None, "{opener}");
        }

        // Nesting composes by the innermost body: a lua
        // span inside a generator suppresses its own body,
        // and the generator body after it generates again.
        let info = parse_spec(
            "Name: foo\n%{expand:\n%{lua:\n%package hidden\n}\n%package sub\nSummary: sub\n}\n",
        );
        assert_eq!(info.subpackages, ["foo-sub"]);

        // A definition inside a generator stores its body
        // the same way; the generator body around it still
        // generates.
        let info = parse_spec(
            "Name: foo\n%{expand:\n%define body %{expand:\n%package hidden\n}\n%package sub\nSummary: sub\n}\n",
        );
        assert_eq!(info.subpackages, ["foo-sub"]);
        // And its backslash continuation covers the next
        // line inside the generator.
        let info = parse_spec(
            "Name: foo\n%{expand:\n%define body \\\n%package hidden\n%package sub\nSummary: sub\n}\n",
        );
        assert_eq!(info.subpackages, ["foo-sub"]);
    }

    #[test]
    fn tag_line_allows_whitespace_before_the_qualifier() {
        // rpm accepts whitespace before a tag qualifier, and
        // `parse_spec` already records the `Requires` form:
        // the line model reads the same grammar.
        for line in [
            "Requires (post): /bin/sh",
            "Requires\t(post) : /bin/sh",
            "Summary (fr): bonjour",
        ] {
            let tag = parse_tag_line(line).unwrap_or_else(|| panic!("{line:?}"));
            assert!(tag.qualifier.is_some(), "{line:?}");
            assert!(tag.whitespace_before_qualifier, "{line:?}");
        }
        // The spelling is recorded, not normalised away, and
        // whitespace before the colon records separately.
        let tag = parse_tag_line("Requires\t(post) : /bin/sh").unwrap();
        assert!(tag.whitespace_before_colon);
        let tag = parse_tag_line("Requires(post): /bin/sh").unwrap();
        assert!(!tag.whitespace_before_qualifier);
        assert!(!tag.whitespace_before_colon);
        let tag = parse_tag_line("Name : foo").unwrap();
        assert!(!tag.whitespace_before_qualifier);
        assert!(tag.whitespace_before_colon);
        let info = parse_spec("Name: foo\nRequires (post): /bin/sh\n");
        assert_eq!(info.requires, ["/bin/sh"]);
        // A qualified `Summary(fr):` is not the main summary:
        // `spec_tag` does not read it as `Summary`.
        assert_eq!(spec_tag("Summary(fr): bonjour", "Summary"), None);
        // Qualifier-then-number is no tag shape, like rpm.
        assert_eq!(parse_tag_line("Requires(post)0: foo"), None);
    }

    #[test]
    fn scan_other_covers_non_bare_word_macro_invocations() {
        // Only a bare `%word` line is a directive; the common
        // macro-invocation shapes classify `Other`.
        let lines = scan_spec_lines(
            "Name: foo\n%prep\n%patch0 -p1\n%files\n%attr(0644,root,root) /path\n%{name}\n%(echo hi)\n%files-foo\n",
        );
        for index in [2, 4, 5, 6, 7] {
            assert_eq!(
                lines[index].kind,
                SpecLineKind::Other,
                "{:?}",
                lines[index].text
            );
        }
        // A grammatical tag is not necessarily a tag
        // `parse_spec` records: generic number/qualifier
        // shapes classify `Tag` in a preamble and record
        // nothing there.
        let lines = scan_spec_lines("Name(foo): bar\nPatch0(foo): a.patch\n");
        assert!(matches!(lines[0].kind, SpecLineKind::Tag(_)));
        assert!(matches!(lines[1].kind, SpecLineKind::Tag(_)));
        let info = parse_spec("Name(foo): bar\nPatch0(foo): a.patch\n");
        assert_eq!(info.name, None);
        assert!(info.patches.is_empty());
    }
}
