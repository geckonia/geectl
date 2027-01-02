//! Parsing of spec files: the tags and lists the validation rules
//! and the generator read — `Name:`, `Version:`, `Epoch:`,
//! `Release:`, `License:`, `%changelog`, subpackages (`%package`),
//! `Source:`/`Patch:` values, and every dependency tag's
//! lines (`Requires:`/`BuildRequires:` as recorded values
//! with conditional flags, the remaining dependency tags
//! as typed [`SpecDependency`] entries). First occurrence wins for the tags; a value is the rest
//! of the line, trimmed, macros left as-is.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::capability::{DependencyTag, RichDependency};
use crate::text::has_suffix_ci;

/// The single-line tag/directive readers and their line
/// types, defined in [`crate::document`] over the same model
/// the document carries and re-exported here so
/// `spec::{TagLine, DirectiveLine, parse_tag_line,
/// parse_directive_line}` resolve: one type each, never a
/// second line model.
pub use crate::document::{DirectiveLine, TagLine, parse_directive_line, parse_tag_line};

/// One dependency recorded from a dependency tag other
/// than `Requires:`/`Provides:`/`BuildRequires:` (those
/// keep their recorded-value lists on [`SpecInfo`]): one
/// dep expression of the tag's comma/whitespace list,
/// parsed tag-aware through
/// [`RichDependency::parse_tagged`] so the zypp spellings
/// convert where they mean something (`packageand(...)`
/// in `Supplements:`, `otherproviders(...)` in
/// `Conflicts:`). A macro-bearing leaf records as the
/// macro node, atoms unexpanded, never as a literal
/// capability. An expression the grammar cannot judge —
/// a conditional macro alone, a malformed spelling —
/// stays recorded with `dependency: None`, never
/// dropped: a consumer refuses it as unjudged instead
/// of reading the tag as absent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpecDependency {
    /// The dep expression as recorded, `%name` expanded
    /// as in `requires` for the runtime tags.
    pub text: String,
    /// Whether the tag sits inside a `%if` / `%ifarch` /
    /// `%ifnarch` / `%ifos` / `%ifnos` block: the
    /// condition is not evaluated (see [`parse_spec`]).
    pub conditional: bool,
    /// The typed dependency, or `None` when the recorded
    /// expression is unjudged (see the type docs).
    pub dependency: Option<RichDependency>,
}

/// The parsed facts of one spec file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpecInfo {
    pub name: Option<String>,
    /// Whether the first `Name:` tag stands inside a
    /// conditional: the spec builds whichever branch holds,
    /// so `name` is one branch's spelling, never a definite
    /// built package — a judge of built names reports the
    /// set unjudged instead of refusing the other branch.
    pub name_conditional: bool,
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
    /// when a bare `%package` names it; see [`parse_spec`]). A
    /// `%package -n` name spelling the `%name` macro carries it
    /// expanded as the macro stands at the declaration; a
    /// redefinition the literal model cannot judge (conditional,
    /// `%undefine`, an included file) leaves the name
    /// macro-bearing, so a consumer reports it unjudged instead
    /// of substituting the original `Name:` tag.
    pub subpackages: Vec<String>,
    /// `Source:` values and `%sourcelist` entries, in order.
    pub sources: Vec<String>,
    /// `Patch:` values and `%patchlist` entries, in order.
    pub patches: Vec<String>,
    /// `Requires:` values (any qualifier), in order, with the
    /// `%name` macro expanded as it stands where each value
    /// is read; an unjudged redefinition leaves the value
    /// macro-bearing.
    pub requires: Vec<String>,
    /// Whether each `Requires:` value sits inside a `%if` /
    /// `%ifarch` / `%ifnarch` / `%ifos` / `%ifnos` block, in the
    /// same order as `requires`: the condition is not evaluated
    /// (see [`parse_spec`]).
    pub requires_conditional: Vec<bool>,
    /// `Provides:` values, in order, `%name` expanded as in
    /// `requires`.
    pub provides: Vec<String>,
    /// Whether each `Provides:` value sits inside a
    /// conditional block, in the same order as `provides`,
    /// as in `requires_conditional`.
    pub provides_conditional: Vec<bool>,
    /// `BuildRequires:` values, in order.
    pub build_requires: Vec<String>,
    /// Whether each `BuildRequires:` value sits inside a
    /// conditional block, in the same order as
    /// `build_requires`, as in `requires_conditional`: a
    /// guarded build dep is not an unconditional one, and
    /// the condition is not evaluated here.
    pub build_requires_conditional: Vec<bool>,
    /// `PreReq:` entries, typed: the obsolete spelling rpm
    /// merges into the built `Requires:` header with the
    /// prereq sense, recorded distinct from `requires` so
    /// a consumer judges the sense itself.
    pub prerequires: Vec<SpecDependency>,
    /// `OrderWithRequires:` entries, typed: ordering only,
    /// never a requirement, recorded distinct from
    /// `requires`.
    pub order_with_requires: Vec<SpecDependency>,
    /// `Conflicts:` entries, typed (`otherproviders(...)`
    /// converts to its node).
    pub conflicts: Vec<SpecDependency>,
    /// `Obsoletes:` entries, typed.
    pub obsoletes: Vec<SpecDependency>,
    /// `Recommends:` entries, typed.
    pub recommends: Vec<SpecDependency>,
    /// `Suggests:` entries, typed.
    pub suggests: Vec<SpecDependency>,
    /// `Supplements:` entries, typed (`packageand(...)`
    /// and the namespace spellings convert).
    pub supplements: Vec<SpecDependency>,
    /// `Enhances:` entries, typed.
    pub enhances: Vec<SpecDependency>,
    /// `BuildConflicts:` entries, typed.
    pub build_conflicts: Vec<SpecDependency>,
    /// `BuildPreReq:` entries, typed: the obsolete
    /// `BuildRequires:` spelling, recorded distinct from
    /// `build_requires`.
    pub build_prerequires: Vec<SpecDependency>,
    /// The `Name:` values of the other spec files merged into
    /// this one (see [`SpecInfo::merge`]): each merged spec
    /// builds its own main package, so its name is a package
    /// this submission provides.
    pub other_names: Vec<String>,
    /// The document context went inexact partway (an exotic
    /// macro span covering later lines, see
    /// [`crate::document::SpecLine::context_exact`]):
    /// collection stopped at the first inexact line, so the
    /// facts here are the exact prefix and later tags,
    /// sections, and entries are unjudged, never read under
    /// the fallback boundary. A judge that needs the whole
    /// spec fails closed on this instead of passing on the
    /// prefix.
    pub context_inexact: bool,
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
///
/// Doc-hidden seam, not stable API: it reads a rest-of-line
/// fragment for the validator's `BuildSystem:` reader, whose
/// line shape is validator-internal. The stable tag readers
/// are [`spec_tag`], [`numbered_tag_definition`], and the
/// document model in [`crate::document`].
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
/// A value that is only a comment reads as `Some("")`:
/// present-but-empty, naming nothing.
pub fn spec_tag(line: &str, tag: &str) -> Option<String> {
    tag_value(line, tag).map(str::to_string)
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
/// the first `Version:` line in a tag preamble, up to
/// `%changelog` — the prose after it carries no tags, so a
/// `Version:` line inside a changelog entry is not a version,
/// and neither is one in `%description` prose.
///
/// Matches rpm tag parsing on the two points that matter here:
/// leading whitespace before the tag is skipped, and the value is
/// a single token — rpm rejects a multi-token Version: (Tag takes
/// single token only) and any # in the value, so the first token
/// is the version on every spec rpm accepts, and a trailing
/// comment never reaches the comparison.
pub fn extract_spec_version(spec_text: &str) -> Option<String> {
    // Tags live in a preamble: a `Version:` in `%description`
    // prose, a comment, or a macro body is not the version,
    // the same context rule `parse_spec` reads tags by — both
    // read the document model, so a `%changelog` or `%package`
    // spelled inside a macro body moves neither reader.
    for line in crate::document::parse_document(spec_text).lines {
        if !line.context_exact {
            // The context from here is the fallback reading:
            // a `Version:` after it may stand in a macro body
            // or changelog prose the exact boundary would
            // show, so no version is judged past this line.
            break;
        }
        if line.macro_depth > 0 || line.continued {
            continue;
        }
        if matches!(
            line.kind,
            crate::document::LineKind::Section(crate::document::SectionLine {
                kind: SectionKind::Changelog,
                ..
            })
        ) {
            break;
        }
        if !line.in_preamble() || matches!(line.kind, crate::document::LineKind::Comment(_)) {
            continue;
        }
        if let Some(rest) = version_line_value(line.text) {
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
    let mut seen_subpackages: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_name = false;
    // The `%name` macro as it stands at each point: the
    // `Name:` tag sets it, a `%define`/`%global name` after
    // the tag redefines it for later `%package -n` lines,
    // and a redefinition the literal model cannot judge
    // makes it unknown, never the original tag by default.
    let mut name_macro = NameMacro::Unset;
    let mut seen_version = false;
    let mut seen_license = false;
    // The document model owns the context — section,
    // conditional depth, macro-body depth, the `%changelog`
    // stop — so a `%package`, `%if`, `%changelog`, or tag
    // spelled inside a multiline macro body moves no state
    // here, exactly as it moves none for a document consumer.
    // Conditional depth is recorded, never evaluated: a
    // `Requires:` under a condition is conditional, and a
    // consumer checks it as if the condition held
    // (fail-closed) and names the guard in the refusal.
    for spec_line in crate::document::parse_document(text).lines {
        if !spec_line.context_exact {
            // Collection stops at the first inexact line:
            // the facts are the exact prefix, and
            // `context_inexact` says the rest is unjudged
            // instead of presenting fallback-read tags,
            // sections, or entries as exact.
            info.context_inexact = true;
            break;
        }
        if spec_line.macro_depth > 0 || spec_line.continued {
            continue;
        }
        let line = spec_line.text;
        let trimmed = line.trim_start();
        if let crate::document::LineKind::Section(section) = &spec_line.kind {
            match section.kind {
                SectionKind::Changelog => {
                    info.has_changelog = true;
                    break;
                }
                SectionKind::Check => info.has_check = true,
                SectionKind::Package => {
                    let args: Vec<&str> = section.args.split_whitespace().collect();
                    let main = info.name.clone().unwrap_or_default();
                    if let Some(sub) = subpackage_name(&main, &args, &name_macro)
                        && seen_subpackages.insert(sub.clone())
                    {
                        info.subpackages.push(sub);
                    }
                }
                _ => {}
            }
            continue;
        }
        // A parser directive that can move the `%name` macro:
        // rpm evaluates these before section parsing, so one
        // inside a list or a later section still counts for
        // the `%package` lines after it.
        if let crate::document::LineKind::ParserDirective(parser) = &spec_line.kind {
            name_macro.apply_parser_directive(parser.kind, line, spec_line.conditional_depth() > 0);
            continue;
        }
        // An inline spelling that defines `name` where it
        // stands — a brace definition, or an `%{expand:}`
        // carrying one — moves the macro like a plain
        // definition line; the value is not judged here, so
        // the macro goes unknown, never definite under the
        // original tag.
        // Comment lines included: rpm expands macros in
        // comments, so a commented-out redefinition still
        // executes — only `%dnl` makes it inert.
        if line_may_define_name_inline(line) {
            name_macro = NameMacro::Unknown;
        }
        // `%sourcelist` / `%patchlist` entries name files one
        // per line. Conditional and parser directives inside
        // a list are directives, not entries: rpm evaluates
        // them before section parsing, so the entries under a
        // condition still count and no file named `%if` or
        // `%dnl` is demanded. A comment names no file either.
        if let Some(section) = spec_line.section
            && matches!(
                section.kind,
                SectionKind::SourceList | SectionKind::PatchList
            )
        {
            if trimmed.is_empty()
                || matches!(
                    spec_line.kind,
                    crate::document::LineKind::Comment(_)
                        | crate::document::LineKind::Conditional(_)
                        | crate::document::LineKind::ParserDirective(_)
                )
            {
                continue;
            }
            let value = trimmed
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string();
            if section.kind == SectionKind::SourceList {
                info.sources.push(value);
            } else {
                info.patches.push(value);
            }
            continue;
        }
        // Tags live in a preamble — the initial one and each
        // `%package` subpackage preamble. A tag-shaped line
        // in `%description` prose, a script section, a
        // comment, or a `%dnl` line is not a tag.
        if !spec_line.in_preamble()
            || matches!(
                spec_line.kind,
                crate::document::LineKind::Comment(_)
                    | crate::document::LineKind::ParserDirective(crate::document::ParserLine {
                        kind: ParserDirectiveKind::Dnl,
                        ..
                    })
            )
        {
            continue;
        }
        if let Some(value) = tag_value(line, "Name") {
            // Every preamble `Name:` sets the `%name` macro,
            // a subpackage preamble's included; only the
            // first is the main package name.
            name_macro.apply_name_tag(value, spec_line.conditional_depth() > 0);
            if !seen_name {
                seen_name = true;
                info.name_conditional = spec_line.conditional_depth() > 0;
                if !value.is_empty() {
                    info.name = Some(value.to_string());
                }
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
            info.provides.push(name_macro.expand(value));
            info.provides_conditional
                .push(spec_line.conditional_depth() > 0);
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
            info.requires.push(name_macro.expand(value));
            info.requires_conditional
                .push(spec_line.conditional_depth() > 0);
        }
        if let Some(value) = requires_value(line, "BuildRequires") {
            info.build_requires.push(value.to_string());
            info.build_requires_conditional
                .push(spec_line.conditional_depth() > 0);
        }
        // The remaining dependency tags record typed, one
        // entry per dep expression: dropping one reads as
        // the tag being absent, which no consumer can
        // distinguish from a spec that never carried it.
        // Runtime tags expand `%name` as `requires` does;
        // the build tags record as written, as
        // `build_requires` does.
        let conditional = spec_line.conditional_depth() > 0;
        for (tag, dependency_tag, expand_name, list) in [
            (
                "PreReq",
                DependencyTag::Requires,
                true,
                &mut info.prerequires,
            ),
            (
                "OrderWithRequires",
                DependencyTag::Requires,
                true,
                &mut info.order_with_requires,
            ),
            (
                "Conflicts",
                DependencyTag::Conflicts,
                true,
                &mut info.conflicts,
            ),
            (
                "Obsoletes",
                DependencyTag::Obsoletes,
                true,
                &mut info.obsoletes,
            ),
            (
                "Recommends",
                DependencyTag::Recommends,
                true,
                &mut info.recommends,
            ),
            (
                "Suggests",
                DependencyTag::Suggests,
                true,
                &mut info.suggests,
            ),
            (
                "Supplements",
                DependencyTag::Supplements,
                true,
                &mut info.supplements,
            ),
            (
                "Enhances",
                DependencyTag::Enhances,
                true,
                &mut info.enhances,
            ),
            (
                "BuildConflicts",
                DependencyTag::Other,
                false,
                &mut info.build_conflicts,
            ),
            (
                "BuildPreReq",
                DependencyTag::BuildRequires,
                false,
                &mut info.build_prerequires,
            ),
        ] {
            if let Some(value) = requires_value(line, tag) {
                let value = if expand_name {
                    name_macro.expand(value)
                } else {
                    value.to_string()
                };
                list.extend(recorded_dependencies(dependency_tag, &value, conditional));
            }
        }
    }
    info
}

/// Split one dependency tag value into its dep expressions
/// and record each typed: RPM lists are comma- or
/// whitespace-separated (`a, b >= 1.0`, `a b`), a version
/// bound belongs to the dep before it, a parenthesised
/// boolean dep and a macro span stay whole (a comma or
/// space inside either never splits, the `%[...]`
/// expression form included), and an unparenthesised
/// boolean keyword or a top-level `|`, spaced or
/// attached to either side, joins its sides into the
/// one expression it spells. An empty comma segment
/// records as an unjudged empty entry, never skipped: the
/// list as written is malformed there, and skipping it
/// would read the list as well-formed.
fn recorded_dependencies(
    tag: DependencyTag,
    value: &str,
    conditional: bool,
) -> Vec<SpecDependency> {
    crate::capability::split_dependency_list(value)
        .into_iter()
        .map(|text| SpecDependency {
            dependency: RichDependency::parse_tagged(tag, &text),
            text,
            conditional,
        })
        .collect()
}

impl SpecInfo {
    /// Merge another spec's facts into this one: the union of
    /// every spec file one package ships, for the check that
    /// reads a package's hard deps. Tags are first-wins (the
    /// first spec's `Name:` / `Version:` / `License:` stand);
    /// the lists concatenate, `Requires:`/`Provides:`/
    /// `BuildRequires:` with their conditional flags and
    /// the typed dependency lists whole, subpackages
    /// deduplicated;
    /// the other spec's own `Name:` joins `other_names`, since
    /// it builds its own main package. Subpackage names and
    /// `Requires:`/`Provides:` values arrive already
    /// expanded with each spec's own `%name` macro at their
    /// read positions, so the union needs no re-expansion.
    pub fn merge(&mut self, other: SpecInfo) {
        // The other spec's name fills a missing `Name:` or joins
        // `other_names` below, never both.
        let mut other_name = other.name;
        if self.name.is_none() {
            self.name = other_name.take();
            self.name_conditional = other.name_conditional;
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
        let mut seen: std::collections::HashSet<String> =
            self.subpackages.iter().cloned().collect();
        for sub in other.subpackages {
            if seen.insert(sub.clone()) {
                self.subpackages.push(sub);
            }
        }
        self.sources.extend(other.sources);
        self.patches.extend(other.patches);
        self.requires.extend(other.requires);
        self.requires_conditional.extend(other.requires_conditional);
        self.provides.extend(other.provides);
        self.provides_conditional.extend(other.provides_conditional);
        self.build_requires.extend(other.build_requires);
        self.build_requires_conditional
            .extend(other.build_requires_conditional);
        self.prerequires.extend(other.prerequires);
        self.order_with_requires.extend(other.order_with_requires);
        self.conflicts.extend(other.conflicts);
        self.obsoletes.extend(other.obsoletes);
        self.recommends.extend(other.recommends);
        self.suggests.extend(other.suggests);
        self.supplements.extend(other.supplements);
        self.enhances.extend(other.enhances);
        self.build_conflicts.extend(other.build_conflicts);
        self.build_prerequires.extend(other.build_prerequires);
        self.context_inexact |= other.context_inexact;
        let mut seen_names: std::collections::HashSet<String> =
            self.other_names.iter().cloned().collect();
        let mut extra: Vec<String> = Vec::new();
        if let Some(name) = other_name
            && self.name.as_deref() != Some(name.as_str())
            && seen_names.insert(name.clone())
        {
            extra.push(name);
        }
        for name in other.other_names {
            if self.name.as_deref() != Some(name.as_str()) && seen_names.insert(name.clone()) {
                extra.push(name);
            }
        }
        self.other_names.extend(extra);
    }
}

/// A spec section directive, classified exactly and
/// case-insensitively: `%Package`, `%PREP`, and `%prep` are
/// the same section, and a token that merely starts with a
/// section name (`%preparation`, `%filetriggerjunk`) is no
/// section at all. File-trigger scriptlets carry the trigger
/// kind as a suffix, and each exact spelling is its own kind.
/// One classification for every reader — `parse_spec`, the
/// document model, the validator's patch scan, and external
/// scanners — so they cannot disagree about where a section
/// starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SectionKind {
    Package,
    Description,
    Prep,
    GenerateBuildRequires,
    Conf,
    Build,
    Install,
    Check,
    Clean,
    Pre,
    Post,
    PreUn,
    PostUn,
    PreTrans,
    PostTrans,
    PreUnTrans,
    PostUnTrans,
    VerifyScript,
    Trigger,
    TriggerIn,
    TriggerUn,
    TriggerPostUn,
    TriggerPreIn,
    FileTrigger,
    FileTriggerIn,
    FileTriggerUn,
    FileTriggerPostUn,
    TransFileTrigger,
    TransFileTriggerIn,
    TransFileTriggerUn,
    TransFileTriggerPostUn,
    SePolicy,
    Files,
    End,
    Changelog,
    SourceList,
    PatchList,
}

impl SectionKind {
    /// Whether this section's body is shell: the build
    /// sections and the install/remove/trigger script
    /// sections, where a `%if<word>` spelling is shell
    /// text unless it is a known macro conditional. One
    /// taxonomy for every reader judging scriptlet
    /// standing.
    pub fn is_scriptlet(self) -> bool {
        matches!(
            self,
            SectionKind::Prep
                | SectionKind::GenerateBuildRequires
                | SectionKind::Conf
                | SectionKind::Build
                | SectionKind::Install
                | SectionKind::Check
                | SectionKind::Clean
                | SectionKind::Pre
                | SectionKind::Post
                | SectionKind::PreUn
                | SectionKind::PostUn
                | SectionKind::PreTrans
                | SectionKind::PostTrans
                | SectionKind::PreUnTrans
                | SectionKind::PostUnTrans
                | SectionKind::VerifyScript
                | SectionKind::Trigger
                | SectionKind::TriggerIn
                | SectionKind::TriggerUn
                | SectionKind::TriggerPostUn
                | SectionKind::TriggerPreIn
                | SectionKind::FileTrigger
                | SectionKind::FileTriggerIn
                | SectionKind::FileTriggerUn
                | SectionKind::FileTriggerPostUn
                | SectionKind::TransFileTrigger
                | SectionKind::TransFileTriggerIn
                | SectionKind::TransFileTriggerUn
                | SectionKind::TransFileTriggerPostUn
                | SectionKind::SePolicy
        )
    }
}

impl SectionKind {
    /// Every section directive token and its kind, canonical
    /// spelling first in each pair.
    const TABLE: &[(&str, SectionKind)] = &[
        ("%package", SectionKind::Package),
        ("%description", SectionKind::Description),
        ("%prep", SectionKind::Prep),
        (
            "%generate_buildrequires",
            SectionKind::GenerateBuildRequires,
        ),
        ("%conf", SectionKind::Conf),
        ("%build", SectionKind::Build),
        ("%install", SectionKind::Install),
        ("%check", SectionKind::Check),
        ("%clean", SectionKind::Clean),
        ("%pre", SectionKind::Pre),
        ("%post", SectionKind::Post),
        ("%preun", SectionKind::PreUn),
        ("%postun", SectionKind::PostUn),
        ("%pretrans", SectionKind::PreTrans),
        ("%posttrans", SectionKind::PostTrans),
        ("%preuntrans", SectionKind::PreUnTrans),
        ("%postuntrans", SectionKind::PostUnTrans),
        ("%verifyscript", SectionKind::VerifyScript),
        ("%trigger", SectionKind::Trigger),
        ("%triggerin", SectionKind::TriggerIn),
        ("%triggerun", SectionKind::TriggerUn),
        ("%triggerpostun", SectionKind::TriggerPostUn),
        ("%triggerprein", SectionKind::TriggerPreIn),
        ("%filetrigger", SectionKind::FileTrigger),
        ("%filetriggerin", SectionKind::FileTriggerIn),
        ("%filetriggerun", SectionKind::FileTriggerUn),
        ("%filetriggerpostun", SectionKind::FileTriggerPostUn),
        ("%transfiletrigger", SectionKind::TransFileTrigger),
        ("%transfiletriggerin", SectionKind::TransFileTriggerIn),
        ("%transfiletriggerun", SectionKind::TransFileTriggerUn),
        (
            "%transfiletriggerpostun",
            SectionKind::TransFileTriggerPostUn,
        ),
        ("%sepolicy", SectionKind::SePolicy),
        ("%files", SectionKind::Files),
        ("%end", SectionKind::End),
        ("%changelog", SectionKind::Changelog),
        ("%sourcelist", SectionKind::SourceList),
        ("%patchlist", SectionKind::PatchList),
    ];

    /// Classify a directive token exactly and
    /// case-insensitively, or `None` when it opens no
    /// section.
    pub fn classify(token: &str) -> Option<SectionKind> {
        token.strip_prefix('%').and_then(SectionKind::classify_name)
    }

    /// Classify a bare section name (no `%`) exactly and
    /// case-insensitively, or `None` when it opens no
    /// section: [`SectionKind::classify`] for a consumer
    /// that already split the directive word from its `%`,
    /// so it never rebuilds the token to ask.
    pub fn classify_name(name: &str) -> Option<SectionKind> {
        SectionKind::TABLE
            .iter()
            .find(|(token, _)| name.eq_ignore_ascii_case(&token[1..]))
            .map(|(_, kind)| *kind)
    }

    /// The canonical lowercase directive token.
    pub fn as_str(self) -> &'static str {
        SectionKind::TABLE
            .iter()
            .find(|(_, kind)| *kind == self)
            .map(|(name, _)| *name)
            .expect("every kind is in the table")
    }

    /// The bare canonical name, without the `%`.
    pub fn name(self) -> &'static str {
        self.as_str().strip_prefix('%').expect("tokens carry the %")
    }

    /// Every section kind, in table order: the enumeration
    /// composition matching needs, over the one table, so a
    /// consumer never keeps its own name list beside the
    /// classification.
    pub fn iter() -> impl Iterator<Item = SectionKind> {
        SectionKind::TABLE.iter().map(|(_, kind)| *kind)
    }
}

/// Whether a directive token opens a spec section, ending any
/// open `%sourcelist` / `%patchlist` list: the boolean form
/// of [`SectionKind::classify`], exact and case-insensitive.
pub fn is_spec_section_directive(token: &str) -> bool {
    SectionKind::classify(token).is_some()
}

/// The canonical lowercase section name a directive token
/// opens (`%Package` and `%PACKAGE` are both
/// `Some("package")`), or `None` when it opens no section:
/// the name form of [`SectionKind::classify`], over the one
/// section table. Section names are case-insensitive in
/// rpm, unlike the conditional and parser directives, and
/// the match is exact: a token that merely starts with a
/// section name (`%preparation`, `%filetriggerfoo`,
/// `%filetrigger-foo`) opens nothing. Compare the canonical
/// name, never the token as written.
pub fn spec_section_name(token: &str) -> Option<&'static str> {
    SectionKind::classify(token).map(|kind| {
        kind.as_str()
            .strip_prefix('%')
            .expect("section tokens carry the %")
    })
}

/// A conditional directive, classified exactly and
/// exact-case, like rpm: the `%if` family rpm supports, the
/// mid-block `%else`/`%elif` forms, and `%endif`. `%IF` is
/// an unknown tag there, not a conditional, unlike the
/// case-insensitive section names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConditionalKind {
    If,
    IfArch,
    IfNArch,
    IfOs,
    IfNos,
    Elif,
    ElifArch,
    ElifOs,
    Else,
    EndIf,
}

impl ConditionalKind {
    const TABLE: &[(&str, ConditionalKind)] = &[
        ("%if", ConditionalKind::If),
        ("%ifarch", ConditionalKind::IfArch),
        ("%ifnarch", ConditionalKind::IfNArch),
        ("%ifos", ConditionalKind::IfOs),
        ("%ifnos", ConditionalKind::IfNos),
        ("%elif", ConditionalKind::Elif),
        ("%elifarch", ConditionalKind::ElifArch),
        ("%elifos", ConditionalKind::ElifOs),
        ("%else", ConditionalKind::Else),
        ("%endif", ConditionalKind::EndIf),
    ];

    /// Classify a directive token exactly and exact-case,
    /// or `None` when it is no conditional directive.
    pub fn classify(token: &str) -> Option<ConditionalKind> {
        token
            .strip_prefix('%')
            .and_then(ConditionalKind::classify_name)
    }

    /// Classify a bare conditional name (no `%`) exactly
    /// and exact-case, or `None` when it is no conditional
    /// directive: [`ConditionalKind::classify`] for a
    /// consumer that already split the directive word from
    /// its `%`. A case-insensitive refusal reading is the
    /// consumer's own lowercasing before this call, never
    /// a second classification here.
    pub fn classify_name(name: &str) -> Option<ConditionalKind> {
        ConditionalKind::TABLE
            .iter()
            .find(|(token, _)| name == &token[1..])
            .map(|(_, kind)| *kind)
    }

    /// The canonical lowercase directive token.
    pub fn as_str(self) -> &'static str {
        ConditionalKind::TABLE
            .iter()
            .find(|(_, kind)| *kind == self)
            .map(|(name, _)| *name)
            .expect("every kind is in the table")
    }

    /// Whether this directive opens a conditional block
    /// (`%if` and kin).
    pub fn is_opener(self) -> bool {
        matches!(
            self,
            ConditionalKind::If
                | ConditionalKind::IfArch
                | ConditionalKind::IfNArch
                | ConditionalKind::IfOs
                | ConditionalKind::IfNos
        )
    }

    /// Whether this directive switches the branch of an open
    /// block without changing its depth (`%elif` forms and
    /// `%else`).
    pub fn is_branch(self) -> bool {
        matches!(
            self,
            ConditionalKind::Elif
                | ConditionalKind::ElifArch
                | ConditionalKind::ElifOs
                | ConditionalKind::Else
        )
    }

    /// Whether this directive closes a conditional block
    /// (`%endif`).
    pub fn is_closer(self) -> bool {
        self == ConditionalKind::EndIf
    }

    /// The bare canonical name, without the `%`.
    pub fn name(self) -> &'static str {
        self.as_str().strip_prefix('%').expect("tokens carry the %")
    }

    /// Every conditional kind, in table order, over the one
    /// table (see [`SectionKind::iter`]).
    pub fn iter() -> impl Iterator<Item = ConditionalKind> {
        ConditionalKind::TABLE.iter().map(|(_, kind)| *kind)
    }
}

/// A conditional opener as written in a spec: a native
/// rpm opener, the same opener with its expression glued
/// to the keyword (`%if0%{?fedora}`,
/// `%ifarch%{?unknown}`), or a macro-defined opener from
/// a SUSE macro package (`%ifpython2` / `%ifpython3`
/// from python singlespec expand to an `%if` guard).
/// The condition is never evaluated: lines under any of
/// these stand guarded, `%else`/`%elif` branch the
/// block, and `%endif` closes it, so an exact tag after
/// the block stands untainted instead of reading in
/// unreliable context behind an unmatched `%endif`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConditionalOpener {
    /// The guard kind: the native kind, or
    /// [`ConditionalKind::If`] for a macro-defined opener.
    pub kind: ConditionalKind,
    /// Whether the opener is macro-defined (`%ifpython2`)
    /// rather than a native rpm keyword, glued or not.
    /// An unknown macro spelling in a scriptlet is shell
    /// text (`%ifup eth0`), not a guard; a known one
    /// guards there too (see `known_macro`).
    pub macro_defined: bool,
    /// Whether a macro-defined opener is a known SUSE
    /// macro-package conditional (python singlespec
    /// `%ifpython2`, `%ifpypy3`, `%ifpycache`,
    /// `%if_python_kind`): those guard in scriptlets
    /// too, where an unknown `%if<word>` spelling is
    /// shell text instead.
    pub known_macro: bool,
}

/// Classify a directive token as a conditional opener,
/// exact-case like rpm (`%IF` opens nothing), or `None`
/// when it opens no conditional block. A macro-defined
/// opener is `%if` glued to a lowercase macro name
/// (`%ifpython2`, `%ifpython3`): the shape SUSE macro
/// packages define conditional logic in, recognised
/// systematically rather than name by name, so the next
/// ecosystem's opener balances the same way. Whether
/// the macro truly expands to a guard is not judged —
/// treating the block as guarded is the fail-closed
/// reading, and an unclosed block stays visible.
pub fn conditional_opener(token: &str) -> Option<ConditionalOpener> {
    if let Some(kind) = ConditionalKind::classify(token) {
        return kind.is_opener().then_some(ConditionalOpener {
            kind,
            macro_defined: false,
            known_macro: false,
        });
    }
    if let Some(kind) = glued_conditional_kind(
        token,
        &[
            ConditionalKind::IfNArch,
            ConditionalKind::IfArch,
            ConditionalKind::IfNos,
            ConditionalKind::IfOs,
            ConditionalKind::If,
        ],
    ) {
        return Some(ConditionalOpener {
            kind,
            macro_defined: false,
            known_macro: false,
        });
    }
    let name = token.strip_prefix("%if")?;
    let mut chars = name.chars();
    if chars
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase() || ch == '_')
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
    {
        // The known SUSE macro-package conditionals:
        // python singlespec flavor guards, whose flavor
        // set drifts with each python release, so the
        // pattern is judged, never an enumerated list.
        let known_macro = name == "pycache"
            || name == "_python_kind"
            || name == "_not_python_kind"
            || name == "pypy3"
            || name.strip_prefix("python").is_some_and(|flavor| {
                !flavor.is_empty() && flavor.chars().all(|ch| ch.is_ascii_digit())
            });
        return Some(ConditionalOpener {
            kind: ConditionalKind::If,
            macro_defined: true,
            known_macro,
        });
    }
    None
}

/// A native conditional with its expression glued to the
/// keyword, or `None` when the glue is no supported
/// expression shape. Longest keyword first:
/// `%ifarch%{?unknown}` is the arch guard with a macro
/// expansion glued to it, not `%if` followed by a longer
/// macro name. Supported glue starts a macro expansion
/// (`%if%{?fedora}`, `%elifarch%{?unknown}`) or, for the
/// plain `%if` / `%elif` expression forms, a digit
/// (`%if0%{?fedora}`, `%elif0%{?fedora}`). Anything else
/// glued to the keyword (`%if(0)`, `%if.foo`, `%if-1`,
/// `%ifarchx`) is literal text or a macro name, never a
/// conditional: in a scriptlet rpm preserves such lines
/// and a following section stands unguarded.
fn glued_conditional_kind(token: &str, candidates: &[ConditionalKind]) -> Option<ConditionalKind> {
    candidates.iter().copied().find(|candidate| {
        token.strip_prefix(candidate.as_str()).is_some_and(|rest| {
            rest.chars().next().is_some_and(|ch| {
                ch == '%'
                    || (ch.is_ascii_digit()
                        && matches!(candidate, ConditionalKind::If | ConditionalKind::Elif))
            })
        })
    })
}

/// Classify a directive token as a conditional branch,
/// exact-case like rpm, or `None` when it branches no
/// block: a native `%else` / `%elif` form, or the same
/// `%elif` form with its expression glued to the keyword
/// (`%elif0%{?fedora}`, `%elifarch%{?unknown}`) under the
/// shared glued grammar ([`conditional_opener`]).
pub fn conditional_branch(token: &str) -> Option<ConditionalKind> {
    if let Some(kind) = ConditionalKind::classify(token) {
        return kind.is_branch().then_some(kind);
    }
    glued_conditional_kind(
        token,
        &[
            ConditionalKind::ElifArch,
            ConditionalKind::ElifOs,
            ConditionalKind::Elif,
        ],
    )
}

/// Whether a directive token is a lexical conditional
/// candidate: a native conditional
/// ([`ConditionalKind::classify`]), a glued native opener
/// or branch, or a macro-defined opener
/// ([`conditional_opener`]), exact-case (`%IF` is none).
/// One set for every reader that must not mistake a
/// conditional for content — list sections in
/// `parse_spec` and in the patch scan alike. Lexical is
/// not active: whether the line actually guards depends
/// on context (an unknown macro spelling such as `%ifup`
/// is shell text in a scriptlet), so context-sensitive
/// readers judge the document model's
/// `LineKind::Conditional`, never this predicate alone.
pub fn is_conditional_directive(token: &str) -> bool {
    ConditionalKind::classify(token).is_some()
        || conditional_opener(token).is_some()
        || conditional_branch(token).is_some()
}

/// A parser directive rpm evaluates before section parsing,
/// classified exactly and exact-case, like rpm: a macro
/// definition or removal, a build conditional, an include,
/// or a `%dnl` comment line. `%DEFINE` defines nothing
/// there, unlike the case-insensitive section names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParserDirectiveKind {
    Define,
    Global,
    Undefine,
    Bcond,
    BcondWith,
    BcondWithout,
    Include,
    Load,
    Dnl,
}

impl ParserDirectiveKind {
    const TABLE: &[(&str, ParserDirectiveKind)] = &[
        ("%define", ParserDirectiveKind::Define),
        ("%global", ParserDirectiveKind::Global),
        ("%undefine", ParserDirectiveKind::Undefine),
        ("%bcond", ParserDirectiveKind::Bcond),
        ("%bcond_with", ParserDirectiveKind::BcondWith),
        ("%bcond_without", ParserDirectiveKind::BcondWithout),
        ("%include", ParserDirectiveKind::Include),
        ("%load", ParserDirectiveKind::Load),
        ("%dnl", ParserDirectiveKind::Dnl),
    ];

    /// Classify a directive token exactly and exact-case,
    /// or `None` when it is no parser directive.
    pub fn classify(token: &str) -> Option<ParserDirectiveKind> {
        token
            .strip_prefix('%')
            .and_then(ParserDirectiveKind::classify_name)
    }

    /// Classify a bare parser-directive name (no `%`)
    /// exactly and exact-case, or `None` when it is no
    /// parser directive: [`ParserDirectiveKind::classify`]
    /// for a consumer that already split the directive
    /// word from its `%`.
    pub fn classify_name(name: &str) -> Option<ParserDirectiveKind> {
        ParserDirectiveKind::TABLE
            .iter()
            .find(|(token, _)| name == &token[1..])
            .map(|(_, kind)| *kind)
    }

    /// The canonical lowercase directive token.
    pub fn as_str(self) -> &'static str {
        ParserDirectiveKind::TABLE
            .iter()
            .find(|(_, kind)| *kind == self)
            .map(|(name, _)| *name)
            .expect("every kind is in the table")
    }

    /// The bare canonical name, without the `%`.
    pub fn name(self) -> &'static str {
        self.as_str().strip_prefix('%').expect("tokens carry the %")
    }

    /// Every parser-directive kind, in table order, over the
    /// one table (see [`SectionKind::iter`]).
    pub fn iter() -> impl Iterator<Item = ParserDirectiveKind> {
        ParserDirectiveKind::TABLE.iter().map(|(_, kind)| *kind)
    }
}

/// Whether a directive token is a parser directive: the
/// boolean form of [`ParserDirectiveKind::classify`], exact
/// and exact-case (`%DEFINE` is none). Inside a
/// `%sourcelist` /
/// `%patchlist` list such a line names no file, in
/// `parse_spec` and in the patch scan alike; a list entry
/// that is a macro expansion (`%{name}.patch`) is none of
/// these and still counts.
pub fn is_parser_directive(token: &str) -> bool {
    ParserDirectiveKind::classify(token).is_some()
}

/// rpm whitespace: ASCII whitespace plus vertical tab. A
/// non-ASCII space neither indents a section nor separates
/// a directive from its argument, while VT and FF indent
/// directives and glue empty expansions like a space.
pub fn is_rpm_whitespace(c: char) -> bool {
    c.is_ascii_whitespace() || c == '\u{b}'
}

/// Where rpm provides a [`ProvidedMacroKind`] from: a
/// built-in macro function rpm itself implements, which a
/// spec cannot redefine (`%define lua ...` errors), or a
/// macro rpm's own macro file defines, which a spec can
/// shadow like any other macro. The distinction is an rpm
/// fact a consumer judging a possibly-shadowed name needs;
/// whether a shadowed form passes or refuses is the
/// consumer's policy, not this model's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProvidedMacroOrigin {
    /// Implemented by rpm as a built-in macro function;
    /// not redefinable.
    Builtin,
    /// Defined by rpm's macro file; redefinable, so a
    /// tracked definition shadows it.
    MacroFile,
}

/// What a [`ProvidedMacroKind`] invocation expands to, as
/// an rpm fact: no text at all (the invocation acts, or
/// discards, and leaves nothing in the expansion), text
/// the surrounding expansion carries, or no expansion at
/// all because the invocation aborts it. The judgement
/// describes a form rpm accepts; a malformed form (a
/// missing argument, say) errors in rpm whatever this
/// says, and the consumer refuses it. Whether a form may
/// pass in a given position is consumer refusal policy
/// and stays consumer-local: `Empty` is not a pass set —
/// it includes side-effecting kinds (`%define`, `%load`,
/// `%undefine`) beside inert ones (`%dnl`, `%nil`), so
/// adoption selects by kind, never by expansion alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProvidedMacroExpansion {
    /// Expands to no text.
    Empty,
    /// Expands to text.
    Text,
    /// Aborts the expansion (`%error`): no output at all,
    /// which is not the same fact as expanding to empty.
    Aborts,
}

/// A macro rpm itself provides, classified exactly and
/// exact-case, like rpm: the built-in macro functions
/// (`%lua`, `%expand`, `%getenv`, ...) and the five
/// definedness macros rpm's macro file defines (`%nil`,
/// `%defined`, `%undefined`, `%with`, `%without`). `%LUA`
/// is an unknown macro there, not a builtin, unlike the
/// case-insensitive section names. The macro-file five
/// assume rpm's standard macro file is loaded and
/// unshadowed before the spec; with custom macro files
/// they may be absent or different, so definedness of a
/// name is still the consumer's to judge.
///
/// This is the literal rpm-fact layer only: which names rpm
/// provides, where from ([`ProvidedMacroKind::origin`]),
/// whether the invocation expands to text, whether rpm
/// macro-expands its argument, and whether its output can
/// carry a newline its expanded argument does not. What a
/// consumer does with those facts — which forms may pass
/// midline, which refuse in header position, how a
/// conditional on a provided name reads — is refusal/taint
/// policy and stays in the consumer; publishing that policy
/// as the shared model would freeze one consumer's
/// judgement as rpm fact, and a wrong shared list there is
/// fail-open. A name this classification does not know is
/// `None`, never a guess, and `None` is not a definedness
/// judgement: the name may be a distro, config, or
/// tag-registered macro, or another macro rpm's macro
/// file defines (`%autopatch`, `%make_build`, ...) — none
/// of which this model claims, because config, tag, and
/// macro-file definedness are the consumer's to judge —
/// and the consumer refuses it fail-closed where the value
/// is a hazard. `%discard` is such an unknown: rpm provides
/// no such macro. The `%bcond` family is likewise absent:
/// it is modelled as [`ParserDirectiveKind`], the judgement
/// its line form needs, and is not classified twice.
/// `%define`/`%global`/`%undefine`/`%load`/`%dnl` appear in
/// both models because both judgements are real: the
/// directive line, and the macro invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProvidedMacroKind {
    Patch,
    Source,
    Basename,
    Define,
    Dirname,
    Dnl,
    Dump,
    Echo,
    Error,
    Exists,
    Expand,
    Expr,
    GetConfDir,
    GetEnv,
    GetNCpus,
    Global,
    Gsub,
    Len,
    Load,
    Lower,
    Lua,
    MacroBody,
    Quote,
    Rep,
    Reverse,
    RpmVersion,
    ShEscape,
    Shrink,
    Sub,
    Suffix,
    Trace,
    U2p,
    Uncompress,
    Undefine,
    Upper,
    Url2Path,
    Verbose,
    Warn,
    Nil,
    Defined,
    Undefined,
    With,
    Without,
}

impl ProvidedMacroKind {
    // Row notes: a plain `%define` body is not expanded
    // at definition time (the `-e` form expands it, which
    // the caller judging options already reads), while a
    // `%global` body is; `%dump`/`%trace` output goes to
    // stderr and their expansion is empty, as is
    // `%warn`'s; `%error` aborts instead; `%verbose`
    // with no argument expands to the verbosity level;
    // `%lua`'s
    // argument is code, not macro-expanded before it runs;
    // a `%macrobody` body can carry a newline its argument
    // does not contain; an `%expr` string literal's `\n`
    // stays literal in the result, so a consumer refusing
    // `%expr` as newline-capable anyway is conservative
    // beyond this fact, which is its policy to keep.
    /// The builtin macro functions in name order, then
    /// the macro-file definedness five, over the one
    /// table.
    const TABLE: &[(&str, ProvidedMacroKind)] = &[
        ("%P", Self::Patch),
        ("%S", Self::Source),
        ("%basename", Self::Basename),
        ("%define", Self::Define),
        ("%dirname", Self::Dirname),
        ("%dnl", Self::Dnl),
        ("%dump", Self::Dump),
        ("%echo", Self::Echo),
        ("%error", Self::Error),
        ("%exists", Self::Exists),
        ("%expand", Self::Expand),
        ("%expr", Self::Expr),
        ("%getconfdir", Self::GetConfDir),
        ("%getenv", Self::GetEnv),
        ("%getncpus", Self::GetNCpus),
        ("%global", Self::Global),
        ("%gsub", Self::Gsub),
        ("%len", Self::Len),
        ("%load", Self::Load),
        ("%lower", Self::Lower),
        ("%lua", Self::Lua),
        ("%macrobody", Self::MacroBody),
        ("%quote", Self::Quote),
        ("%rep", Self::Rep),
        ("%reverse", Self::Reverse),
        ("%rpmversion", Self::RpmVersion),
        ("%shescape", Self::ShEscape),
        ("%shrink", Self::Shrink),
        ("%sub", Self::Sub),
        ("%suffix", Self::Suffix),
        ("%trace", Self::Trace),
        ("%u2p", Self::U2p),
        ("%uncompress", Self::Uncompress),
        ("%undefine", Self::Undefine),
        ("%upper", Self::Upper),
        ("%url2path", Self::Url2Path),
        ("%verbose", Self::Verbose),
        ("%warn", Self::Warn),
        ("%defined", Self::Defined),
        ("%nil", Self::Nil),
        ("%undefined", Self::Undefined),
        ("%with", Self::With),
        ("%without", Self::Without),
    ];

    /// Classify a macro token exactly and exact-case, or
    /// `None` when rpm provides no such macro.
    pub fn classify(token: &str) -> Option<ProvidedMacroKind> {
        ProvidedMacroKind::TABLE
            .iter()
            .find(|(row_token, _)| *row_token == token)
            .map(|(_, kind)| *kind)
    }

    /// Classify a bare macro name exactly and exact-case,
    /// or `None` when rpm provides no such macro. A
    /// `%`-prefixed token is no name.
    pub fn classify_name(name: &str) -> Option<ProvidedMacroKind> {
        ProvidedMacroKind::TABLE
            .iter()
            .find(|(row_token, _)| row_token.strip_prefix('%') == Some(name))
            .map(|(_, kind)| *kind)
    }

    /// The canonical macro token, with the `%`.
    pub fn as_str(self) -> &'static str {
        ProvidedMacroKind::TABLE
            .iter()
            .find(|(_, kind)| *kind == self)
            .map(|(token, _)| *token)
            .expect("every kind is in the table")
    }

    /// The bare canonical name, without the `%`.
    pub fn name(self) -> &'static str {
        self.as_str().strip_prefix('%').expect("tokens carry the %")
    }

    /// Where rpm provides this macro from, and so whether
    /// a spec definition can shadow it.
    pub fn origin(self) -> ProvidedMacroOrigin {
        // Exhaustive on purpose: a kind added without
        // judging its origin must not compile into a
        // trusting default.
        match self {
            ProvidedMacroKind::Defined
            | ProvidedMacroKind::Nil
            | ProvidedMacroKind::Undefined
            | ProvidedMacroKind::With
            | ProvidedMacroKind::Without => ProvidedMacroOrigin::MacroFile,
            ProvidedMacroKind::Patch
            | ProvidedMacroKind::Source
            | ProvidedMacroKind::Basename
            | ProvidedMacroKind::Define
            | ProvidedMacroKind::Dirname
            | ProvidedMacroKind::Dnl
            | ProvidedMacroKind::Dump
            | ProvidedMacroKind::Echo
            | ProvidedMacroKind::Error
            | ProvidedMacroKind::Exists
            | ProvidedMacroKind::Expand
            | ProvidedMacroKind::Expr
            | ProvidedMacroKind::GetConfDir
            | ProvidedMacroKind::GetEnv
            | ProvidedMacroKind::GetNCpus
            | ProvidedMacroKind::Global
            | ProvidedMacroKind::Gsub
            | ProvidedMacroKind::Len
            | ProvidedMacroKind::Load
            | ProvidedMacroKind::Lower
            | ProvidedMacroKind::Lua
            | ProvidedMacroKind::MacroBody
            | ProvidedMacroKind::Quote
            | ProvidedMacroKind::Rep
            | ProvidedMacroKind::Reverse
            | ProvidedMacroKind::RpmVersion
            | ProvidedMacroKind::ShEscape
            | ProvidedMacroKind::Shrink
            | ProvidedMacroKind::Sub
            | ProvidedMacroKind::Suffix
            | ProvidedMacroKind::Trace
            | ProvidedMacroKind::U2p
            | ProvidedMacroKind::Uncompress
            | ProvidedMacroKind::Undefine
            | ProvidedMacroKind::Upper
            | ProvidedMacroKind::Url2Path
            | ProvidedMacroKind::Verbose
            | ProvidedMacroKind::Warn => ProvidedMacroOrigin::Builtin,
        }
    }

    /// Whether an invocation expands to no text, to
    /// text, or aborts the expansion.
    pub fn expansion(self) -> ProvidedMacroExpansion {
        // Exhaustive on purpose (see `origin`). `%verbose`
        // is `Text`: with no argument it expands to the
        // verbosity level (`0`), and only the argument
        // form expands to nothing, so the unconditional
        // judgement must not claim no text.
        match self {
            ProvidedMacroKind::Define
            | ProvidedMacroKind::Dnl
            | ProvidedMacroKind::Dump
            | ProvidedMacroKind::Echo
            | ProvidedMacroKind::Global
            | ProvidedMacroKind::Load
            | ProvidedMacroKind::Trace
            | ProvidedMacroKind::Undefine
            | ProvidedMacroKind::Warn
            | ProvidedMacroKind::Nil => ProvidedMacroExpansion::Empty,
            ProvidedMacroKind::Error => ProvidedMacroExpansion::Aborts,
            ProvidedMacroKind::Patch
            | ProvidedMacroKind::Source
            | ProvidedMacroKind::Basename
            | ProvidedMacroKind::Dirname
            | ProvidedMacroKind::Exists
            | ProvidedMacroKind::Expand
            | ProvidedMacroKind::Expr
            | ProvidedMacroKind::GetConfDir
            | ProvidedMacroKind::GetEnv
            | ProvidedMacroKind::GetNCpus
            | ProvidedMacroKind::Gsub
            | ProvidedMacroKind::Len
            | ProvidedMacroKind::Lower
            | ProvidedMacroKind::Lua
            | ProvidedMacroKind::MacroBody
            | ProvidedMacroKind::Quote
            | ProvidedMacroKind::Rep
            | ProvidedMacroKind::Reverse
            | ProvidedMacroKind::RpmVersion
            | ProvidedMacroKind::ShEscape
            | ProvidedMacroKind::Shrink
            | ProvidedMacroKind::Sub
            | ProvidedMacroKind::Suffix
            | ProvidedMacroKind::U2p
            | ProvidedMacroKind::Uncompress
            | ProvidedMacroKind::Upper
            | ProvidedMacroKind::Url2Path
            | ProvidedMacroKind::Verbose
            | ProvidedMacroKind::Defined
            | ProvidedMacroKind::Undefined
            | ProvidedMacroKind::With
            | ProvidedMacroKind::Without => ProvidedMacroExpansion::Text,
        }
    }

    /// Whether rpm macro-expands the invocation's argument
    /// before the macro acts on it. The argument of the
    /// kinds that answer `false` — `%dnl`, `%verbose`,
    /// `%nil`, `%lua` code, and a plain `%define` body —
    /// is not expanded as macro text, so a form inside it
    /// does not expand there. The `%define` answer is the
    /// plain form only: a `-e` definition expands its
    /// body, so a consumer that has not read the options
    /// must not treat a form in a definition body as
    /// inert on this bool alone. Kinds taking no argument
    /// still expand one written anyway before refusing it.
    pub fn expands_argument(self) -> bool {
        // Exhaustive on purpose (see `origin`): a new
        // kind must be judged, not defaulted.
        match self {
            ProvidedMacroKind::Define
            | ProvidedMacroKind::Dnl
            | ProvidedMacroKind::Lua
            | ProvidedMacroKind::Verbose
            | ProvidedMacroKind::Nil => false,
            ProvidedMacroKind::Patch
            | ProvidedMacroKind::Source
            | ProvidedMacroKind::Basename
            | ProvidedMacroKind::Dirname
            | ProvidedMacroKind::Dump
            | ProvidedMacroKind::Echo
            | ProvidedMacroKind::Error
            | ProvidedMacroKind::Exists
            | ProvidedMacroKind::Expand
            | ProvidedMacroKind::Expr
            | ProvidedMacroKind::GetConfDir
            | ProvidedMacroKind::GetEnv
            | ProvidedMacroKind::GetNCpus
            | ProvidedMacroKind::Global
            | ProvidedMacroKind::Gsub
            | ProvidedMacroKind::Len
            | ProvidedMacroKind::Load
            | ProvidedMacroKind::Lower
            | ProvidedMacroKind::MacroBody
            | ProvidedMacroKind::Quote
            | ProvidedMacroKind::Rep
            | ProvidedMacroKind::Reverse
            | ProvidedMacroKind::RpmVersion
            | ProvidedMacroKind::ShEscape
            | ProvidedMacroKind::Shrink
            | ProvidedMacroKind::Sub
            | ProvidedMacroKind::Suffix
            | ProvidedMacroKind::Trace
            | ProvidedMacroKind::U2p
            | ProvidedMacroKind::Uncompress
            | ProvidedMacroKind::Undefine
            | ProvidedMacroKind::Upper
            | ProvidedMacroKind::Url2Path
            | ProvidedMacroKind::Warn
            | ProvidedMacroKind::Defined
            | ProvidedMacroKind::Undefined
            | ProvidedMacroKind::With
            | ProvidedMacroKind::Without => true,
        }
    }

    /// Whether the expansion can carry a newline the
    /// expanded argument does not contain: `%lua` output,
    /// a `%getenv` value, a `%macrobody` body, and
    /// `%expand`, which re-expands its expanded argument
    /// — a `%%`-escaped form in it (`%%{getenv:...}`)
    /// introduces what the expanded argument only names.
    /// Every other kind's output is bounded by its
    /// expanded argument or is a single-line value.
    pub fn may_introduce_newline(self) -> bool {
        // Exhaustive on purpose (see `origin`): the
        // `false` answer is the trusting one, so a new
        // kind must be judged, not defaulted into it.
        match self {
            ProvidedMacroKind::Expand
            | ProvidedMacroKind::GetEnv
            | ProvidedMacroKind::Lua
            | ProvidedMacroKind::MacroBody => true,
            ProvidedMacroKind::Patch
            | ProvidedMacroKind::Source
            | ProvidedMacroKind::Basename
            | ProvidedMacroKind::Define
            | ProvidedMacroKind::Dirname
            | ProvidedMacroKind::Dnl
            | ProvidedMacroKind::Dump
            | ProvidedMacroKind::Echo
            | ProvidedMacroKind::Error
            | ProvidedMacroKind::Exists
            | ProvidedMacroKind::Expr
            | ProvidedMacroKind::GetConfDir
            | ProvidedMacroKind::GetNCpus
            | ProvidedMacroKind::Global
            | ProvidedMacroKind::Gsub
            | ProvidedMacroKind::Len
            | ProvidedMacroKind::Load
            | ProvidedMacroKind::Lower
            | ProvidedMacroKind::Quote
            | ProvidedMacroKind::Rep
            | ProvidedMacroKind::Reverse
            | ProvidedMacroKind::RpmVersion
            | ProvidedMacroKind::ShEscape
            | ProvidedMacroKind::Shrink
            | ProvidedMacroKind::Sub
            | ProvidedMacroKind::Suffix
            | ProvidedMacroKind::Trace
            | ProvidedMacroKind::U2p
            | ProvidedMacroKind::Uncompress
            | ProvidedMacroKind::Undefine
            | ProvidedMacroKind::Upper
            | ProvidedMacroKind::Url2Path
            | ProvidedMacroKind::Verbose
            | ProvidedMacroKind::Warn
            | ProvidedMacroKind::Defined
            | ProvidedMacroKind::Nil
            | ProvidedMacroKind::Undefined
            | ProvidedMacroKind::With
            | ProvidedMacroKind::Without => false,
        }
    }

    /// Every provided-macro kind, in table order, over the
    /// one table (see [`SectionKind::iter`]).
    pub fn iter() -> impl Iterator<Item = ProvidedMacroKind> {
        ProvidedMacroKind::TABLE.iter().map(|(_, kind)| *kind)
    }
}

/// The separator rpm accepts between a definition keyword,
/// its options, and the defined name: space and tab only.
/// A form feed, CR, or VT there is malformed in rpm, never
/// a separator this model reads past. Narrower than
/// [`is_rpm_whitespace`] on purpose: the two judgements
/// differ, and a consumer must pick the one its position
/// needs rather than re-deriving either.
pub fn is_separator_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t')
}

/// Whether `name`, taken whole, is a macro name as this
/// model reads one: an ASCII letter or `_`, then ASCII
/// letters, digits, or `_`. The one grammar definition
/// parsing judges by, applied there to the maximal
/// `[A-Za-z0-9_]` run it extracts: a definition reads
/// `%define a-b body` as defining `a` with body `-b body`,
/// while a consumer holding a composed whole name is
/// judged stricter, so `is_macro_name("a-b")` is false.
/// It is also the only argument form whose
/// `defined`/`with` return is certainly `0` or `1`.
pub fn is_macro_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The macro a `Source<n>`/`Patch<n>` tag registers
/// (`Source2:` registers `SOURCE2`), or `None` when `tag`
/// is no such tag. The tag name is case-insensitive like
/// every tag read here; unnumbered is 0 and leading zeros
/// normalise away. A number at or past 2^31 registers
/// nothing this model names and reads as `None`, never a
/// truncated or wrapped macro name.
pub fn source_patch_macro_name(tag: &str) -> Option<String> {
    for prefix in ["source", "patch"] {
        let Some(rest) = tag
            .get(..prefix.len())
            .filter(|head| head.eq_ignore_ascii_case(prefix))
            .map(|_| &tag[prefix.len()..])
        else {
            continue;
        };
        if !rest.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let number: u64 = if rest.is_empty() {
            0
        } else {
            rest.parse().ok()?
        };
        if number >= 2_147_483_648 {
            return None;
        }
        return Some(format!("{}{number}", prefix.to_ascii_uppercase()));
    }
    None
}

fn trim_separator_start(text: &str) -> &str {
    text.trim_start_matches(is_separator_whitespace)
}

/// What [`skip_define_options`] judged: the text after the
/// options and whether they expand the body at definition
/// time (`-e`) or define globally (`-g`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DefineOptions<'a> {
    /// The text after the skipped options.
    pub rest: &'a str,
    /// `-e` was present: the body expands at definition.
    pub expand: bool,
    /// `-g` was present: the definition is global.
    pub global: bool,
}

/// Skip `%define` option tokens (`-e`/`-g`, combined,
/// separate, or glued to the keyword or the name) before
/// the defined name. Only `%define` takes options in rpm;
/// a caller counting definition constructs conservatively
/// may skip them after `%global`/`%undefine` too, where rpm
/// errors, so an option-bearing spelling never hides a
/// name from the count. A dash run carrying any other
/// letter is no option and stops the skip.
pub fn skip_define_options(rest: &str) -> DefineOptions<'_> {
    let mut rest = rest;
    let mut expand = false;
    let mut global = false;
    loop {
        let trimmed = trim_separator_start(rest);
        let Some(after_dash) = trimmed.strip_prefix('-') else {
            return DefineOptions {
                rest: trimmed,
                expand,
                global,
            };
        };
        let run = after_dash
            .find(|c: char| c != 'e' && c != 'g')
            .unwrap_or(after_dash.len());
        if run == 0 {
            return DefineOptions {
                rest: trimmed,
                expand,
                global,
            };
        }
        expand |= after_dash[..run].contains('e');
        global |= after_dash[..run].contains('g');
        rest = &after_dash[run..];
        if !rest.starts_with(is_separator_whitespace) {
            // Attached to the name: the name starts here.
            return DefineOptions {
                rest,
                expand,
                global,
            };
        }
    }
}

/// One macro definition: a `%define`/`%global` line or the
/// argument of a brace form (`%{define:name body}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacroDefinition<'a> {
    /// `Define` or `Global`, as written.
    pub kind: ParserDirectiveKind,
    /// The defined macro name.
    pub name: &'a str,
    /// The definition body, separator-trimmed at the start;
    /// empty when none is written.
    pub body: &'a str,
    /// The definition is global: `%global`, or `%define -g`.
    pub global: bool,
    /// The body expands at definition time: `%global`, or
    /// `%define` with `-e` or `-g`.
    pub expand_at_definition: bool,
    /// `Some(spec)` for a parametric definition, where the
    /// spec is the getopt option string; `None` is plain.
    pub options: Option<&'a str>,
}

/// The head of one definition argument: the defined name
/// and the text after it, judged without reading the
/// parametric option list or the body. A caller scanning
/// many overlapping definition spellings on one line reads
/// each head once; reading the option list per spelling
/// instead rescans the suffix to its distant `)` per
/// opener, quadratic on repeated parametric spellings.
struct DefinitionHead<'a> {
    name: &'a str,
    /// The text after the name: a parametric option list
    /// and body, or a separator and body.
    tail: &'a str,
    /// The byte offset of the parametric `(` in the
    /// argument, when the tail opens one.
    parametric_at: Option<usize>,
    expand: bool,
    option_global: bool,
}

fn definition_head<'a>(argument: &'a str, global_keyword: bool) -> Option<DefinitionHead<'a>> {
    let (rest, expand, option_global) = if global_keyword {
        (trim_separator_start(argument), false, false)
    } else {
        let options = skip_define_options(argument);
        (options.rest, options.expand, options.global)
    };
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    if !is_macro_name(name) {
        return None;
    }
    let parametric_at = tail.starts_with('(').then(|| argument.len() - tail.len());
    Some(DefinitionHead {
        name,
        tail,
        parametric_at,
        expand,
        option_global,
    })
}

fn definition_from_argument<'a>(
    argument: &'a str,
    global_keyword: bool,
) -> Option<MacroDefinition<'a>> {
    let head = definition_head(argument, global_keyword)?;
    let (body, options) = if let Some(params) = head.tail.strip_prefix('(') {
        let close = params.find(')')?;
        (
            trim_separator_start(&params[close + 1..]),
            Some(&params[..close]),
        )
    } else {
        (trim_separator_start(head.tail), None)
    };
    Some(MacroDefinition {
        kind: if global_keyword {
            ParserDirectiveKind::Global
        } else {
            ParserDirectiveKind::Define
        },
        name: head.name,
        body,
        global: global_keyword || head.option_global,
        expand_at_definition: global_keyword || head.expand || head.option_global,
        options,
    })
}

/// The head of a plain definition line: the argument
/// after the keyword and whether the keyword is
/// `%global`, under the same keyword boundary
/// [`parse_macro_definition`] judges.
fn definition_line_argument(line: &str) -> Option<(&str, bool)> {
    let trimmed = line.trim_start();
    [("%global", true), ("%define", false)]
        .iter()
        .find_map(|(keyword, global)| {
            trimmed
                .strip_prefix(keyword)
                .filter(|rest| {
                    rest.starts_with(is_separator_whitespace) || (!global && rest.starts_with('-'))
                })
                .map(|rest| (rest, *global))
        })
}

/// The name a plain definition line defines, judged
/// exactly as [`parse_macro_definition`] judges it --
/// a parametric spelling counts only when its option
/// list closes -- without scanning for that closer:
/// `last_close_paren` is the byte offset of the last
/// `)` in `line`, which the caller computes once for
/// the line, so a closing paren exists after the
/// parametric `(` exactly when the last one stands
/// after it.
pub(crate) fn macro_definition_name(line: &str, last_close_paren: Option<usize>) -> Option<&str> {
    let (argument, global_keyword) = definition_line_argument(line)?;
    let head = definition_head(argument, global_keyword)?;
    if let Some(parametric_at) = head.parametric_at {
        let parametric_at = line.len() - argument.len() + parametric_at;
        if last_close_paren.is_none_or(|close| close <= parametric_at) {
            return None;
        }
    }
    Some(head.name)
}

/// The name a plain definition spelling may set: the
/// head alone, with no judgement of the parametric
/// option list or body after it, so an unclosed
/// parametric spelling still names its target. A
/// poison reader scanning embedded spellings takes
/// this superset instead of rescanning the suffix
/// per opener for a closer it does not need.
pub fn macro_definition_may_set_name(line: &str) -> Option<&str> {
    let (argument, global_keyword) = definition_line_argument(line)?;
    definition_head(argument, global_keyword).map(|head| head.name)
}

/// The name a brace definition argument may set, the
/// argument form of [`macro_definition_may_set_name`].
pub fn macro_definition_argument_may_set_name(
    argument: &str,
    global_keyword: bool,
) -> Option<&str> {
    definition_head(argument, global_keyword).map(|head| head.name)
}

/// Parse a plain `%define`/`%global` line, exact-case like
/// rpm (`%DEFINE` defines nothing): the keyword, optional
/// `-e`/`-g` options on `%define`, the name, an optional
/// parametric option list, and the body. Leading whitespace
/// indent is skipped, as the document model reads it; the
/// separator after the keyword stays space/tab only, and
/// any other leading text is no definition.
pub fn parse_macro_definition(line: &str) -> Option<MacroDefinition<'_>> {
    let (rest, global_keyword) = definition_line_argument(line)?;
    definition_from_argument(rest, global_keyword)
}

/// Parse the argument of a brace definition form
/// (`%{define:name body}` / `%{global:name body}`): the
/// text after the keyword and its separator, judged by the
/// same name/options/body reading as the plain line.
pub fn parse_macro_definition_argument(
    argument: &str,
    global_keyword: bool,
) -> Option<MacroDefinition<'_>> {
    definition_from_argument(argument, global_keyword)
}

/// Parse a plain `%undefine name` line, exact-case: the
/// undefined name, or `None`. Extra words after a space/tab
/// separator still undefine in rpm; trailing text glued to
/// the name with anything else does not.
pub fn parse_macro_undefinition(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let rest = trimmed
        .strip_prefix("%undefine")
        .filter(|rest| rest.starts_with(is_separator_whitespace))?;
    let rest = trim_separator_start(rest);
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    (is_macro_name(name) && (tail.is_empty() || tail.starts_with(is_separator_whitespace)))
        .then_some(name)
}

/// The number of a numbered tag definition: absent (bare
/// `Patch:` is Patch0), digits as written, or a macro
/// expansion (`Patch%{n}:`, `Patch1%{n}:`) whose number
/// cannot be judged here — the definition still names its
/// file either way. The shape set is closed: every spelling
/// rpm accepts is one of these three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagNumber<'a> {
    /// No number written: `Patch:`.
    Bare,
    /// Digits as written: `Patch12:` is `Numbered("12")`.
    /// Parsing them (and refusing a number out of range) is
    /// the consumer's judge step, never a silent truncation
    /// here.
    Numbered(&'a str),
    /// A macro expansion in the number: `Patch%{n}:`.
    Macro,
}

/// One numbered-tag definition line: its number shape and
/// the file its value names (first token after the colon;
/// empty when the value is empty or only a comment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NumberedTagDefinition<'a> {
    /// The number shape.
    pub number: TagNumber<'a>,
    /// The file the definition names.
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

/// Doc-hidden seam, not stable API: the closer-stack state
/// machine the validator's scans drive character by
/// character. The stable macro surface is
/// [`crate::document::macro_spans`], which wraps this model;
/// exposing the raw stack would freeze scan mechanics no
/// consumer should reimplement.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct MacroClosers {
    frames: Vec<MacroFrame>,
    /// Frame indices by closer (`}` then `)`), all frames
    /// and macro frames separately, so ancestor lookup is
    /// O(1) instead of a reverse scan per delimiter under
    /// deep nesting.
    frame_positions: [Vec<usize>; 2],
    macro_positions: [Vec<usize>; 2],
    /// Indices of frames carrying plain/shell depth, by
    /// closer: the ancestor a closer decrements.
    depth_positions: [std::collections::BTreeSet<usize>; 2],
    /// Line generation: frames opened before the current
    /// generation are carried from an earlier line.
    generation: u64,
    /// Total shell depth: shell frames plus shell kinds
    /// carried on macro frames, maintained incrementally
    /// so reading it is O(1) at any nesting depth.
    shell_depth: usize,
}

fn closer_index(closer: char) -> usize {
    usize::from(closer == ')')
}

/// One open frame: a macro (`%{`/`%(`) or, in the macro-body
/// scan, a shell expansion or group (`${`, `$(`, `{`, `(`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct MacroFrame {
    closer: char,
    plain_depth: usize,
    /// Opened on an earlier line of a macro body: shell
    /// quotes inside it are body shell state, unlike a
    /// same-line straddle.
    generation: u64,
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

    /// Open macro frames, shell frames excluded: a span
    /// reader closing spans by frame pops counts these.
    pub(crate) fn macro_frame_count(&self) -> usize {
        self.macro_positions[0].len() + self.macro_positions[1].len()
    }

    fn push_frame(&mut self, frame: MacroFrame) {
        self.shell_depth += frame.shell_kinds.len() + usize::from(frame.shell);
        let at = self.frames.len();
        let index = closer_index(frame.closer);
        self.frame_positions[index].push(at);
        if !frame.shell {
            self.macro_positions[index].push(at);
        }
        self.frames.push(frame);
    }

    fn pop_frame(&mut self) -> Option<MacroFrame> {
        let frame = self.frames.pop()?;
        self.shell_depth -= frame.shell_kinds.len() + usize::from(frame.shell);
        let at = self.frames.len();
        let index = closer_index(frame.closer);
        debug_assert_eq!(self.frame_positions[index].last(), Some(&at));
        self.frame_positions[index].pop();
        if !frame.shell {
            debug_assert_eq!(self.macro_positions[index].last(), Some(&at));
            self.macro_positions[index].pop();
        }
        self.depth_positions[index].remove(&at);
        Some(frame)
    }

    fn truncate_frames(&mut self, at: usize) {
        while self.frames.len() > at {
            self.pop_frame();
        }
    }

    fn refresh_depth(&mut self, at: usize) {
        let frame = &self.frames[at];
        let index = closer_index(frame.closer);
        if frame.plain_depth + frame.shell_kinds.len() > 0 {
            self.depth_positions[index].insert(at);
        } else {
            self.depth_positions[index].remove(&at);
        }
    }

    fn nearest_macro(&self, closer: char) -> Option<usize> {
        self.macro_positions[closer_index(closer)].last().copied()
    }

    /// The innermost open frame's closer, when one is open.
    pub(crate) fn innermost_closer(&self) -> Option<char> {
        self.frames.last().map(|frame| frame.closer)
    }

    /// Open a macro frame for a `%{` or `%(` opener.
    #[doc(hidden)]
    pub fn open_macro(&mut self, open: char) {
        self.push_frame(MacroFrame {
            closer: if open == '{' { '}' } else { ')' },
            plain_depth: 0,
            generation: self.generation,
            shell_kinds: Vec::new(),
            shell: false,
            shell_kind: None,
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
        if let Some(at) = self.nearest_macro(closer) {
            self.frames[at].shell_kinds.push(kind);
            self.shell_depth += 1;
            self.refresh_depth(at);
        } else {
            self.push_frame(MacroFrame {
                closer,
                plain_depth: 0,
                generation: self.generation,
                shell_kinds: Vec::new(),
                shell: true,
                shell_kind: Some(kind),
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
        self.generation += 1;
    }

    /// What cloning and comparing this stack costs, in
    /// frames plus shell depth carried on them: the
    /// quote-simulation budget charge for a simulation.
    pub(crate) fn clone_cost(&self) -> usize {
        self.frames.len() + self.shell_level()
    }

    /// Total shell nesting: shell frames plus shell depth
    /// carried on macro frames.
    fn shell_level(&self) -> usize {
        self.shell_depth
    }

    /// Whether the shell context sits inside a macro
    /// body carried from an earlier line: the shell
    /// frames themselves open on the body line, so any
    /// carried frame below them marks body shell state,
    /// unlike a same-line define straddle where no frame
    /// is carried.
    fn shell_context_carried(&self) -> bool {
        self.in_shell_context()
            && self
                .frames
                .first()
                .is_some_and(|frame| frame.generation < self.generation)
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
            if let Some(at) = self.nearest_macro(closer) {
                self.frames[at].plain_depth += 1;
                self.refresh_depth(at);
            } else if shell {
                // A plain group inherits the enclosing
                // kind: a subshell or brace group is a
                // command list, a group inside word text
                // or an array stays word/element text.
                let kind = self.innermost_shell_kind().unwrap_or(ShellKind::Command);
                self.push_frame(MacroFrame {
                    closer,
                    plain_depth: 0,
                    generation: self.generation,
                    shell_kinds: Vec::new(),
                    shell: true,
                    shell_kind: Some(kind),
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
                    self.shell_depth -= 1;
                } else {
                    frame.plain_depth -= 1;
                }
                let at = self.frames.len() - 1;
                self.refresh_depth(at);
            } else {
                self.pop_frame();
            }
            return;
        }
        if let Some(&at) = self.depth_positions[closer_index(closer)].last() {
            let frame = &mut self.frames[at];
            if !frame.shell_kinds.is_empty() {
                frame.shell_kinds.pop();
                self.shell_depth -= 1;
            } else {
                frame.plain_depth -= 1;
            }
            self.refresh_depth(at);
            return;
        }
        // A closer whose matching frame is buried under shell
        // frames only still closes it: the shell frames were
        // plain text to rpm (`%(echo {)` ends at its `)`).
        // A matching frame buried under another macro frame
        // closes nothing here — that shape is rpm-invalid
        // where it expands, and the longer span only reports
        // conservative, never a false pass.
        if let Some(&at) = self.frame_positions[closer_index(closer)].last()
            && self
                .macro_positions
                .iter()
                .all(|positions| positions.last().is_none_or(|&last| last <= at))
        {
            self.truncate_frames(at);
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
    /// A quote character already proven to have no closing
    /// quote on this line: later occurrences in the suffix
    /// cannot close either, so the suffix scan runs once
    /// per line, not once per quote.
    no_close: Option<char>,
    /// The open quote is a `$'...'` ANSI-C quote, where
    /// a backslash escapes the next character.
    ansi: bool,
    /// Remaining quote-simulation work for this scan, in
    /// bytes scanned plus closer-stack depth charged per
    /// simulation clone, set from the first quote's line
    /// length. Repeated quotes inside a macro that does
    /// not close on the line would otherwise rescan the
    /// unchanged suffix per quote, quadratic in the
    /// number of quote pairs (and in nesting depth, via
    /// the stack clone). Past the budget a quote judges
    /// inert and the scan is exotic (see
    /// `budget_exhausted`): the span only reads longer,
    /// and consumers that report exotic composition
    /// report the line unjudgeable instead of judging
    /// the longer span exactly.
    sim_budget: Option<usize>,
    /// Quote-decision work spent in this scan: the
    /// closing-quote search, the quoted-segment scans,
    /// and every simulation charge. A caller walking
    /// adjacent spans under one shared budget charges
    /// this work against its own scan budget, so a
    /// simulation that read the remaining suffix is
    /// charged for the suffix it read, not the token it
    /// returned.
    sim_work: usize,
    /// The simulation budget ran out: quote judgement
    /// past this point is the inert fallback, exotic
    /// composition beyond the judged bound.
    budget_exhausted: bool,
    /// A quote judgement depended on the text past the
    /// quote in a way appending more text could reverse:
    /// no closing quote stood in the fed text, the span
    /// ended under neither reading or only under the
    /// plain one, a carried shell context decided, or
    /// the simulation budget ran out. A scan carrying
    /// one is exact for the text fed so far but must not
    /// be extended over an appended segment; the caller
    /// rescans the joined line whole. A quote whose
    /// segment carries a macro opener (plain), carries
    /// nothing reactive, leaves the closer stack as it
    /// found it, or ends its span under the inert
    /// reading settles where it stands, however the line
    /// grows.
    unsettled: bool,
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

    /// Drop an open shell quote without touching a plain
    /// segment: macro-text scans carry no quote state
    /// outside a macro span.
    pub(crate) fn clear_open(&mut self) {
        self.open = None;
        self.escaped = false;
        self.ansi = false;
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
    pub(crate) fn feed(&mut self, c: char, rest: &str, closers: &MacroClosers, body: bool) -> bool {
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
            if !closers.is_empty() {
                if self.no_close == Some(c) {
                    self.unsettled = true;
                    return false;
                }
                let (close_at, searched) = quote_closes_at(c, rest);
                self.sim_work = self.sim_work.saturating_add(searched);
                let Some(close_at) = close_at else {
                    self.no_close = Some(c);
                    self.unsettled = true;
                    return false;
                };
                if !self.quote_is_inert(c, rest, close_at, closers, body) {
                    self.plain = Some(c);
                    self.plain_escaped = false;
                    return false;
                }
            }
            self.open = Some(c);
            return true;
        }
        false
    }
}

impl QuoteState {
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
    fn quote_is_inert(
        &mut self,
        quote: char,
        rest: &str,
        close_at: usize,
        closers: &MacroClosers,
        body: bool,
    ) -> bool {
        // A macro opener inside the quoted segment is live
        // macro text in the segment (macro expansion
        // precedes shell quoting), so the quote is a plain
        // segment even when a plain brace pair inside the
        // nested macro keeps the span open on the line
        // under the plain reading.
        let segment = &rest[..close_at];
        // The opener and reactive scans below each read
        // the segment; charge both reads.
        self.sim_work = self.sim_work.saturating_add(2 * segment.len());
        let bytes = segment.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && bytes.get(i + 1) == Some(&b'%') {
                i += 2;
                continue;
            }
            if bytes[i] == b'%' && matches!(bytes.get(i + 1), Some(b'{' | b'(')) {
                return false;
            }
            i += 1;
        }
        // A segment carrying nothing the simulation reacts
        // to (no delimiter, escape, or opener) leaves the
        // closer stack exactly as it found it under the
        // plain reading, so both readings judge the same
        // and the quote is inert — no stack clone, however
        // deep the nesting.
        let reactive = bytes
            .iter()
            .any(|byte| matches!(byte, b'\\' | b'{' | b'}' | b'(' | b')'))
            || (body
                && bytes
                    .windows(2)
                    .any(|pair| pair[0] == b'$' && matches!(pair[1], b'{' | b'(')));
        if !reactive {
            return true;
        }
        self.ensure_sim_budget(rest);
        // A segment whose plain reading leaves the closer
        // stack exactly as it found it (`'{print}'`)
        // judges the same under both readings: the plain
        // simulation over the rest is this segment, then the
        // same suffix the inert simulation reads, so the
        // quote is inert without rescanning that suffix per
        // quote pair inside a macro that does not close on
        // the line. The simulation clones the stack, so it
        // is charged depth plus segment length against the
        // budget; exhaustion judges inert, exotic.
        if !self.charge_sim_budget(closers.clone_cost() + segment.len()) {
            self.unsettled = true;
            return true;
        }
        if simulate_span(closers, segment, body, false, None)
            .is_some_and(|(after_segment, _)| after_segment == *closers)
        {
            return true;
        }
        // Early exit once the span ends: simulating the whole
        // suffix per quote is quadratic in adjacent quoted
        // macros. The remaining simulations share one work
        // budget for the scan (see `sim_budget`); exhausting
        // it judges inert, the longer-span reading.
        let Some(inert_after) =
            self.simulate_budgeted(closers, &rest[close_at + quote.len_utf8()..], body, true)
        else {
            self.unsettled = true;
            return true;
        };
        if inert_after.is_empty() {
            return true;
        }
        // Past here the judgement reads the suffix to its
        // end: appended text can end the span under one
        // reading, reopen it under the other, or restore
        // the shell level, so the scan must not extend.
        self.unsettled = true;
        if closers.in_shell_context()
            && closers.shell_context_carried()
            && inert_after.shell_level() < closers.shell_level()
        {
            return true;
        }
        match self.simulate_budgeted(closers, rest, body, false) {
            Some(plain_after) => !plain_after.is_empty(),
            None => true,
        }
    }

    /// One suffix simulation charged against the scan's
    /// simulation budget: `None` when the budget runs out
    /// before the simulation reaches the line end or an
    /// empty stack. The budget is a multiple of the first
    /// simulation's line length, so a line's ordinary
    /// quotes (each simulation ending at its span's
    /// closer) never exhaust it; only repeated rescans of
    /// an unchanged suffix do.
    fn simulate_budgeted(
        &mut self,
        closers: &MacroClosers,
        text: &str,
        body: bool,
        stop_when_empty: bool,
    ) -> Option<MacroClosers> {
        // The simulation clones the closer stack; charge
        // its depth beside the bytes scanned so deep
        // nesting cannot multiply the work per quote.
        if !self.charge_sim_budget(closers.clone_cost()) {
            return None;
        }
        let budget = self.sim_budget.unwrap_or(0);
        match simulate_span(closers, text, body, stop_when_empty, Some(budget)) {
            Some((result, scanned)) => {
                self.sim_work = self.sim_work.saturating_add(scanned);
                self.sim_budget = Some(budget.saturating_sub(scanned));
                Some(result)
            }
            None => {
                // The capped scan spent the whole budget;
                // later quotes must not rescan it again.
                self.sim_work = self.sim_work.saturating_add(budget);
                self.sim_budget = Some(0);
                self.budget_exhausted = true;
                None
            }
        }
    }

    /// Set the simulation budget from the first quote's
    /// line length: a multiple of it, so a line's
    /// ordinary quotes never exhaust it.
    fn ensure_sim_budget(&mut self, rest: &str) {
        if self.sim_budget.is_none() {
            // Sizing the budget from the line reads the
            // remaining line once; a caller walking
            // adjacent spans seeds one shared budget
            // instead, so the sizing scan does not repeat
            // per span over the quote-bearing suffix.
            let line_len = rest.find('\n').unwrap_or(rest.len());
            self.sim_work = self.sim_work.saturating_add(line_len);
            self.sim_budget = Some(line_len.saturating_mul(8).saturating_add(4096));
        }
    }

    /// Seed the simulation budget from a caller sharing
    /// one budget over a walk of adjacent spans: the
    /// budget is then the walk's, not this span's line,
    /// and no sizing scan reads the suffix.
    pub(crate) fn seed_sim_budget(&mut self, budget: usize) {
        self.sim_budget = Some(budget);
    }

    /// The simulation budget left, when one stands.
    pub(crate) fn sim_budget_remaining(&self) -> Option<usize> {
        self.sim_budget
    }

    /// Quote-decision work spent in this scan.
    pub(crate) fn sim_work(&self) -> usize {
        self.sim_work
    }

    /// Charge `cost` against the simulation budget:
    /// false, marking the scan exotic, when it runs out.
    fn charge_sim_budget(&mut self, cost: usize) -> bool {
        self.sim_work = self.sim_work.saturating_add(cost);
        let budget = self.sim_budget.unwrap_or(0);
        if cost > budget {
            self.sim_budget = Some(0);
            self.budget_exhausted = true;
            return false;
        }
        self.sim_budget = Some(budget - cost);
        true
    }

    /// Grow the simulation budget for text appended to
    /// the line after the budget was set, by the same
    /// multiple of the appended length the budget was
    /// set with: a scan extended segment by segment
    /// then carries the budget a whole-line scan of the
    /// joined text carries, and settled quotes charge
    /// it identically under either reading.
    pub(crate) fn grow_sim_budget(&mut self, appended_len: usize) {
        if let Some(budget) = &mut self.sim_budget {
            *budget = budget.saturating_add(appended_len.saturating_mul(8));
        }
    }
}

/// The closer stack after feeding `chars` as macro-span
/// text: macro and (in the body scan) shell openers open
/// frames, plain delimiters follow the shared model, and
/// a backslash escapes the next character, as in rpm.
fn simulate_span(
    closers: &MacroClosers,
    text: &str,
    body: bool,
    stop_when_empty: bool,
    cap: Option<usize>,
) -> Option<(MacroClosers, usize)> {
    // Bound to the physical line, lazily so the
    // early exit still stops a few chars in on a long
    // line: a trailing backslash must not consume the
    // newline and let the next line's closer decide
    // this line's quote.
    let mut closers = closers.clone();
    let mut chars = text.char_indices().peekable();
    let mut scanned = 0;
    while let Some((at, c)) = chars.next() {
        if c == '\n' {
            break;
        }
        if cap.is_some_and(|cap| at > cap) {
            return None;
        }
        scanned = at + c.len_utf8();
        match c {
            '\\' => {
                if matches!(chars.peek(), None | Some((_, '\n'))) {
                    break;
                }
                let (at, next) = chars.next().expect("peeked escape");
                scanned = at + next.len_utf8();
            }
            '%' if matches!(chars.peek(), Some((_, '%'))) => {
                // `%%` is one literal percent segment, as
                // in every other scan: the second `%` opens
                // nothing (`%%{` is literal text, `%%%{`
                // is a literal percent plus a live opener).
                let (at, percent) = chars.next().expect("peeked percent");
                scanned = at + percent.len_utf8();
            }
            '%' if matches!(chars.peek(), Some((_, '{' | '('))) => {
                let (at, opener) = chars.next().expect("peeked opener");
                scanned = at + opener.len_utf8();
                closers.open_macro(opener);
            }
            // Plain and shell openers feed the stack only
            // inside a span, as in the scanner model: once
            // the stack empties, a `{` is token text and
            // opens no shell frame keeping the plain
            // reading alive (`'}%%{'` straddles). A macro
            // opener outside the span still opens one.
            '$' if body && !closers.is_empty() && matches!(chars.peek(), Some((_, '{' | '('))) => {
                let (at, opener) = chars.next().expect("peeked opener");
                scanned = at + opener.len_utf8();
                closers.open_shell(opener);
            }
            '{' | '(' | '}' | ')' if body && !closers.is_empty() => closers.plain_or_shell(c),
            '{' | '(' | '}' | ')' if !closers.is_empty() => closers.plain_or_close(c),
            _ => {}
        }
        if stop_when_empty && closers.is_empty() {
            break;
        }
    }
    Some((closers, scanned))
}

/// Where `quote` closes in `rest`, honouring backslash
/// escapes inside double quotes, and the bytes the
/// search read: to the closing quote, or to the line
/// end when none stands there.
fn quote_closes_at(quote: char, rest: &str) -> (Option<usize>, usize) {
    let mut escaped = false;
    for (at, c) in rest.char_indices() {
        if c == '\n' {
            return (None, at);
        }
        if escaped {
            escaped = false;
        } else if c == '\\' && quote == '"' {
            escaped = true;
        } else if c == quote {
            return (Some(at), at + c.len_utf8());
        }
    }
    (None, rest.len())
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
/// | quote | span-scoped `QuoteState`, shell context included; a quote inside a word-text expansion (`${}`, extglob) opens word-quote state protecting the frame closer, and a command opener inside double quotes (word or shell) opens a command frame | same span-scoped judgement inside a macro span (a balanced quote is inert, a straddling or unclosed one is plain macro text); a quote outside a span is macro text and opens nothing |
/// | plain segment | inert until the plain closing quote; span delimiters feed the closer stack and a `%{`/`%(` opener inside it opens a live macro frame whose content feeds segment/shell state as expanded text (its quote toggles the segment, its separator splits) until it closes | same |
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
    /// Frame counts of the `%{expand:` frames still
    /// open, innermost last: a literal-percent definition
    /// construct standing inside one is rescanned when
    /// the expansion lands, one standing after its
    /// closing brace is literal text.
    expand_frames: Vec<usize>,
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
    /// Macro-text mode (the document span reader and the
    /// conditional/numbered span scans): quote judgement
    /// inside a macro span is the shared one, but text
    /// outside a span carries no shell, quote, or comment
    /// state — a macro spelled in a comment, in changelog
    /// prose, or inside shell quotes is still a span, as
    /// rpm expands it there.
    macro_text: bool,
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
        Self::new(MacroClosers::default(), false, true, false)
    }

    /// The macro-body scan over a closer stack carried
    /// across lines: shell openers and plain openers open
    /// shell frames/depth inside the body.
    #[doc(hidden)]
    pub fn body(mut closers: MacroClosers) -> Self {
        closers.mark_carried();
        Self::new(closers, true, true, false)
    }

    /// The document span reader over a closer stack carried
    /// across lines: body shell frames inside a span, the
    /// shared quote judgement, and no shell/comment state
    /// outside a span, so every macro span in the text is
    /// recorded raw.
    pub(crate) fn document(mut closers: MacroClosers) -> Self {
        closers.mark_carried();
        Self::new(closers, true, true, true)
    }

    /// A macro-span-only scan (conditional span, macro
    /// number): the shared quote judgement inside the span
    /// — a balanced quote is inert there exactly as in the
    /// shell scans, so the scans cannot disagree about
    /// where the span ends — and no shell or comment state
    /// outside it.
    #[doc(hidden)]
    pub fn macro_only() -> Self {
        Self::new(MacroClosers::default(), false, true, true)
    }

    fn new(closers: MacroClosers, body: bool, shell_state: bool, macro_text: bool) -> Self {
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
            expand_frames: Vec::new(),
            segment_toggled_off: false,
            prev_char: None,
            escaped_delimiter: false,
            quote: QuoteState::default(),
            escaped: false,
            comment: false,
            body,
            shell_state,
            macro_text,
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

    /// Whether the scan stands inside a `%{expand:`
    /// frame still open.
    #[doc(hidden)]
    pub fn in_expand(&self) -> bool {
        !self.expand_frames.is_empty()
    }

    /// Whether a quote judgement so far could reverse
    /// if more text were appended (see `QuoteState`):
    /// the scan is exact for the text fed, but must not
    /// be extended over an appended segment.
    #[doc(hidden)]
    pub fn quote_unsettled(&self) -> bool {
        self.quote.unsettled
    }

    /// Grow the quote-simulation budget for a segment
    /// about to be appended to the scanned line.
    #[doc(hidden)]
    pub fn grow_quote_sim_budget(&mut self, appended_len: usize) {
        self.quote.grow_sim_budget(appended_len);
    }

    /// Seed the quote-simulation budget from a caller
    /// sharing one budget over a walk of adjacent spans.
    pub(crate) fn seed_quote_sim_budget(&mut self, budget: usize) {
        self.quote.seed_sim_budget(budget);
    }

    /// The quote-simulation budget left, when one stands.
    pub(crate) fn quote_sim_budget_remaining(&self) -> Option<usize> {
        self.quote.sim_budget_remaining()
    }

    /// Quote-decision work spent in this scan.
    pub(crate) fn quote_sim_work(&self) -> usize {
        self.quote.sim_work()
    }

    /// Open a macro frame for a `%{`/`%(` opener whose
    /// following text is `rest`, recording an
    /// `%{expand:` frame while it stands open.
    fn open_macro_tracked(&mut self, open: char, rest: &str) {
        self.closers.open_macro(open);
        if rest.starts_with("{expand:") {
            self.expand_frames.push(self.closers.frame_count());
        }
    }

    /// Open a macro frame for an opener the caller has
    /// already consumed (the conditional scan's `%{?`).
    #[doc(hidden)]
    pub fn open_macro_frame(&mut self, open: char) {
        self.closers.open_macro(open);
    }

    /// Open macro frames, shell frames excluded.
    pub(crate) fn macro_frame_count(&self) -> usize {
        self.closers.macro_frame_count()
    }

    #[doc(hidden)]
    pub fn into_closers(self) -> MacroClosers {
        self.closers
    }

    /// Feed one character, with the rest of the line after
    /// it (for the span-scoped quote decision) and the
    /// next character (for opener recognition).
    #[doc(hidden)]
    pub fn step(&mut self, c: char, rest: &str, next: Option<char>) -> ScanStep {
        let step = self.step_inner(c, rest, next);
        // An expand frame whose closer popped it (or a
        // truncation past it) stands open no longer. The
        // depths stand strictly increasing, so popping
        // the tail is the whole update.
        let frames = self.closers.frame_count();
        while self
            .expand_frames
            .last()
            .is_some_and(|&depth| depth > frames)
        {
            self.expand_frames.pop();
        }
        if self.quote.budget_exhausted {
            // Quote judgement past the simulation budget
            // is the inert fallback: exotic composition,
            // reported unjudgeable by consumers that judge
            // shell composition, never judged exactly.
            self.exotic_construct = true;
        }
        self.prev_char = Some(c);
        step
    }

    fn step_inner(&mut self, c: char, rest: &str, next: Option<char>) -> ScanStep {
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
                    self.open_macro_tracked(next.expect("checked opener"), rest);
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
                self.open_macro_tracked(next.expect("checked opener"), rest);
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
        if self.shell_state
            && !(self.macro_text && !self.in_macro() && self.plain_nested == 0)
            && self.shell_closers.innermost_word_text()
        {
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
        if self.shell_state
            && !self.macro_text
            && self.ansi_pending
            && c == '\''
            && !self.in_macro()
        {
            self.ansi_pending = false;
            self.quote.open_ansi();
            self.at_word_start = false;
            return ScanStep::Inert;
        }
        self.ansi_pending = false;
        // Macro text outside a span carries no quote state:
        // a quote there opens nothing and protects no macro
        // opener spelled inside it.
        let macro_text_outside = self.macro_text && !self.in_macro() && self.plain_nested == 0;
        if macro_text_outside && self.quote.open_quote().is_some() {
            self.quote.clear_open();
        }
        if self.shell_state
            && !macro_text_outside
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
            && !self.macro_text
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
            self.open_macro_tracked(next.expect("checked opener"), rest);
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
            && !self.macro_text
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

/// Consume one or more macro expansions attached to a tag
/// name or its digits (`Patch%{n}`, `Patch1%n`), returning
/// the text after them. `None` when a `%` opens nothing
/// recognisable or a braced expansion never closes: the
/// shape is unjudgeable, never guessed at. One reader for
/// [`numbered_tag_definition`] and the document tag reader,
/// so the two cannot disagree about a macro-numbered tag;
/// plain delimiters, escapes and quotes follow the
/// document span model (`Patch%{?n:{2}}:` ends at the
/// macro's own `}`, not the brace group's).
pub(crate) fn consume_macro_number(mut rest: &str) -> Option<&str> {
    // One quote-simulation budget over the whole chain:
    // a quoted closer in each token otherwise resets
    // the budget per token and rescans the remaining
    // suffix for its line end, quadratic in the chain.
    let mut budget = rest.len().saturating_mul(8).saturating_add(4096);
    while rest.starts_with('%') {
        rest = consume_one_macro_number(rest, &mut budget).0.ok()?;
    }
    Some(rest)
}

/// Consume one macro expansion at the head of `rest`,
/// the single-token form of [`consume_macro_number`]:
/// the text after it, or the bytes the failed token
/// scan read, with the quote-decision work the span
/// scan spent beside it. A caller consuming a chain
/// token by token beside forms this reader does not
/// consume (`%[..]`) reads each token once under one
/// shared quote-simulation `budget` (sized by the
/// caller from the chain length and reused over the
/// chain); retrying the whole-chain reader per token
/// instead rescans the chain quadratically when a
/// later token fails it, and a fresh budget per token
/// rescans the quote-bearing suffix per quoted closer.
pub(crate) fn consume_one_macro_number<'a>(
    rest: &'a str,
    budget: &mut usize,
) -> (Result<&'a str, usize>, usize) {
    if !rest.starts_with('%') {
        return (Err(0), 0);
    }
    if !rest[1..].starts_with(['{', '(']) {
        // Bare macro number (`Patch%n:`): the macro name
        // attaches to the tag like the braced form. A
        // conditional marker may stand before the name
        // in either order (`Patch%?n:`, `Patch%!?n:`,
        // `Patch%?!n:`), as the tag scanner reads it.
        let name_start = if rest[1..].starts_with("!?") || rest[1..].starts_with("?!") {
            3
        } else if rest[1..].starts_with(['?', '!']) {
            2
        } else {
            1
        };
        let name_len = rest[name_start..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if name_len == 0 {
            return (Err(name_start), 0);
        }
        return (Ok(&rest[name_start + name_len..]), 0);
    }
    // The document span model owns where the macro
    // number ends, first span only: rescanning the
    // remaining suffix per adjacent macro is
    // quadratic, and a straddling quoted closer ends
    // the span where the model ends it. An inexact span
    // ends nowhere judgable: the shape is refused like
    // an unclosed one, never numbered by the fallback
    // end.
    let (span, work) = crate::document::first_macro_span_budgeted(rest, budget);
    // The span scan read to its closer, or to the end
    // of the text when it never closed.
    let scanned = span.as_ref().map_or(rest.len(), |span| span.span.end);
    match span.filter(|span| span.span.start == 0 && span.closed && span.exact) {
        Some(span) => (Ok(&rest[span.span.end..]), work),
        None => (Err(scanned), work),
    }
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

/// The `%name` macro's standing while [`parse_spec`] walks
/// the spec: unset before any `Name:` tag or definition,
/// known while its value is one literal token, and unknown
/// once a redefinition the literal model cannot judge could
/// have moved it — a conditional definition, an
/// `%undefine`, an `%include`/`%load` whose contents may
/// define it, an option-carrying definition, or a body that
/// is empty, multi-token, or continued. A known value may
/// still carry other macros (`%global name %{nil}bar`):
/// expansion then leaves a macro-bearing name, which a
/// consumer reports unjudged.
enum NameMacro {
    Unset,
    Known(String),
    Unknown,
}

impl NameMacro {
    fn apply_name_tag(&mut self, value: &str, conditional: bool) {
        *self = if conditional || value.is_empty() || value.split_whitespace().count() != 1 {
            NameMacro::Unknown
        } else {
            NameMacro::Known(value.to_string())
        };
    }

    fn apply_parser_directive(&mut self, kind: ParserDirectiveKind, line: &str, conditional: bool) {
        match kind {
            ParserDirectiveKind::Define | ParserDirectiveKind::Global => {
                match parse_macro_definition(line) {
                    Some(definition) if definition.name == "name" => {
                        let body = definition.body;
                        *self = if conditional
                            || body.is_empty()
                            || body.split_whitespace().count() != 1
                            || body.ends_with('\\')
                        {
                            NameMacro::Unknown
                        } else {
                            NameMacro::Known(body.to_string())
                        };
                    }
                    Some(definition) => {
                        // A definition whose body redefines
                        // `name` when invoked: whether and
                        // where it runs is not judged, so the
                        // macro is unknown from here, never
                        // definite under the original tag.
                        if line_may_define_name_inline(definition.body) {
                            *self = NameMacro::Unknown;
                        }
                    }
                    // A definition this reader cannot parse
                    // may define `name` under a spelling it
                    // does not judge.
                    None => *self = NameMacro::Unknown,
                }
            }
            ParserDirectiveKind::Undefine => {
                if parse_macro_undefinition(line).is_none_or(|name| name == "name") {
                    *self = NameMacro::Unknown;
                }
            }
            ParserDirectiveKind::Include | ParserDirectiveKind::Load => {
                *self = NameMacro::Unknown;
            }
            ParserDirectiveKind::Bcond
            | ParserDirectiveKind::BcondWith
            | ParserDirectiveKind::BcondWithout
            | ParserDirectiveKind::Dnl => {}
        }
    }

    /// Expand the `%name` macro in one `-n` spelling as it
    /// stands now; unset or unknown leaves the spelling
    /// macro-bearing for the consumer to report unjudged.
    fn expand(&self, text: &str) -> String {
        match self {
            NameMacro::Known(name) => expand_name_macro(text, name),
            NameMacro::Unset | NameMacro::Unknown => text.to_string(),
        }
    }
}

/// Whether `text` carries an inline spelling that defines
/// or undefines the `name` macro where it stands or when
/// invoked: a brace definition (`%{global:name ...}`) or a
/// plain definition spelling inside a macro body or an
/// `%{expand:}`. The value is never judged here — a hit
/// makes the macro unknown, so a later declaration is
/// reported unjudged instead of definite.
fn line_may_define_name_inline(text: &str) -> bool {
    // A definition keyword, its separator (any run of
    // space/tab, a brace colon included), an optional
    // `-e`/`-g` option run on `%define`, then the macro
    // name `name` at a word boundary.
    for keyword in [
        "%define",
        "%global",
        "%undefine",
        "%{define",
        "%{global",
        "%{undefine",
    ] {
        let mut rest = text;
        while let Some(at) = rest.find(keyword) {
            // The separator: whitespace, or the brace
            // form's colon (`%{global:name ...}` carries
            // the keyword after `%{`).
            let tail = rest[at + keyword.len()..].trim_start_matches([' ', '\t', ':']);
            let tail = match tail.strip_prefix('-') {
                Some(options) => {
                    let run = options
                        .find(|c: char| c != 'e' && c != 'g')
                        .unwrap_or(options.len());
                    if run == 0 {
                        tail
                    } else {
                        options[run..].trim_start_matches([' ', '\t'])
                    }
                }
                None => tail,
            };
            if let Some(after) = tail.strip_prefix("name")
                && !after
                    .chars()
                    .next()
                    .is_some_and(|next| next.is_ascii_alphanumeric() || next == '_')
            {
                return true;
            }
            rest = &rest[at + keyword.len()..];
        }
    }
    false
}

/// Expand the name macro in one subpackage spelling:
/// `%{name}` anywhere, and bare `%name` only where the
/// macro name ends there — `%namefoo` and `%name_devel`
/// are other macros and stay literal, so the caller's
/// remaining-`%` check reads them unjudged. One pass: a
/// value carrying `%{name}` itself is not rescanned.
fn expand_name_macro(text: &str, name: &str) -> String {
    let mut expanded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('%') {
        expanded.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(after) = tail.strip_prefix("%%") {
            // An escaped percent: the name after it is
            // literal text, never the macro.
            expanded.push_str("%%");
            rest = after;
        } else if let Some(after) = tail.strip_prefix("%{name}") {
            expanded.push_str(name);
            rest = after;
        } else if let Some(after) = tail.strip_prefix("%name").filter(|after| {
            !after
                .chars()
                .next()
                .is_some_and(|next| next.is_ascii_alphanumeric() || next == '_')
        }) {
            expanded.push_str(name);
            rest = after;
        } else {
            expanded.push('%');
            rest = &tail[1..];
        }
    }
    expanded.push_str(rest);
    expanded
}

/// The subpackage a `%package` line names: `-n <name>` is the full
/// name, with the `%name` macro expanded as it stands at the
/// declaration; a bare argument is `<main>-<arg>`, naming off the
/// main package whatever the macro now holds; no argument is the
/// main package itself. Only the `-n` form names a subpackage by
/// flag: `-f <file>` names the file list, so its value is skipped,
/// never read as a name (`%package -f foo.lang devel` is `devel`,
/// not `foo.lang`). `None` when the line carries only flags and no
/// name (a bare `%package` before `Name:` is known).
fn subpackage_name(main: &str, args: &[&str], name_macro: &NameMacro) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if arg == "-n" {
            return args.get(i + 1).map(|name| name_macro.expand(name));
        }
        if arg == "-f" {
            i += 2;
            continue;
        }
        // Any other argument is the suffix form, a joined
        // flag spelling included: rpm reads
        // `%package -nfoo` as the suffix `-nfoo`, building
        // `<main>--nfoo`, never as the `-n` flag.

        if main.is_empty() {
            return None;
        }
        return Some(format!("{main}-{}", name_macro.expand(arg)));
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
    // The ascii shape every file name carries matches on
    // bytes with no allocation; anything else matches on
    // characters, one `?` per character either way.
    if pattern.is_ascii() && text.is_ascii() {
        glob_here(pattern.as_bytes(), 0, text.as_bytes(), 0)
    } else {
        let pat: Vec<char> = pattern.chars().collect();
        let txt: Vec<char> = text.chars().collect();
        glob_here(&pat, 0, &txt, 0)
    }
}

/// The index just past the `]` closing the `[...]` class starting
/// at `pat[start]`, or `None` when the class never closes — an
/// unterminated `[` is a literal `[`, not a class.
fn class_end<T: Copy + PartialEq + From<u8>>(pat: &[T], start: usize) -> Option<usize> {
    let mut i = start + 1;
    if i < pat.len() && (pat[i] == T::from(b'!') || pat[i] == T::from(b'^')) {
        i += 1;
    }
    // A `]` first is a literal member, not the closer.
    if i < pat.len() && pat[i] == T::from(b']') {
        i += 1;
    }
    while i < pat.len() {
        // A `\` quotes the next character: an escaped `]` is a
        // literal member, never the closer.
        if pat[i] == T::from(b'\\') {
            i += 2;
            continue;
        }
        if pat[i] == T::from(b']') {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// One member of a `[...]` class at `pat[*i]`, advancing past
/// it: a `\` quotes the next character, so `\-` is a literal `-`
/// and `\]` a literal `]` — never a range operator or the closer.
fn class_member<T: Copy + PartialEq + From<u8>>(pat: &[T], i: &mut usize) -> T {
    if pat[*i] == T::from(b'\\') && *i + 1 < pat.len() {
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
fn class_matches<T: Copy + PartialEq + PartialOrd + From<u8>>(
    pat: &[T],
    start: usize,
    end: usize,
    c: T,
) -> bool {
    let mut i = start + 1;
    let negated = if i < end && (pat[i] == T::from(b'!') || pat[i] == T::from(b'^')) {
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
        if i < end - 1 && pat[i] == T::from(b'-') && i + 1 < end - 1 {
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
fn single_match_len<T: Copy + PartialEq + PartialOrd + From<u8>>(
    pat: &[T],
    pi: usize,
    c: T,
) -> usize {
    // A `\` quotes the next pattern character: `\*` is a literal
    // `*`, `\[` a literal `[` — never a wildcard or a class.
    if pat[pi] == T::from(b'\\') && pi + 1 < pat.len() {
        return if pat[pi + 1] == c { 2 } else { 0 };
    }
    // A terminated `[...]` class is tried before the literal: a
    // literal `[` only ever matches an unterminated `[`.
    if pat[pi] == T::from(b'[') {
        if let Some(end) = class_end(pat, pi) {
            if class_matches(pat, pi, end, c) {
                return end - pi;
            }
            return 0;
        }
        // Unterminated `[`: literal.
        if c == T::from(b'[') {
            return 1;
        }
        return 0;
    }
    if pat[pi] == T::from(b'?') || (pat[pi] != T::from(b'*') && pat[pi] == c) {
        return 1;
    }
    0
}

/// Iterative `*`/`?`/`[...]` glob, linear in the text per star: the
/// recursive version backtracked over every split per `*`
/// (exponential worst case).
fn glob_here<T: Copy + PartialEq + PartialOrd + From<u8>>(
    pat: &[T],
    mut pi: usize,
    txt: &[T],
    mut ti: usize,
) -> bool {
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
        if pi < pat.len() && pat[pi] == T::from(b'*') {
            while pi < pat.len() && pat[pi] == T::from(b'*') {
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
    while pi < pat.len() && pat[pi] == T::from(b'*') {
        pi += 1;
    }
    pi == pat.len()
}

/// Placeholder for a literal `%` from an escaped `%%` or
/// `\%` (see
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
/// expanded matcher uses with nothing pinned, so the two agree on the same
/// entry/file pair and differ
/// only in the pinning: the expanded matcher expands `%{name}`/
/// `%{version}` to the spec's values, this one wildcards them.
pub fn source_value_matches(value: &str, file: &str) -> bool {
    glob_match(&source_value_glob_pattern(value), file)
}

/// The glob pattern a `Source:`/`Patch:` value matches
/// through, derived once so a value judged against many
/// files derives it once, not per file.
fn source_value_glob_pattern(value: &str) -> String {
    let base = url_basename(value);
    let normalized = expand_known_macros(base, None, None);
    let mut pattern = String::new();
    let mut rest = normalized.as_str();
    // One quote-simulation budget over every macro in
    // the value: a quoted closer in each otherwise
    // resets the budget per macro and rescans the
    // remaining suffix for its line end, quadratic in
    // adjacent quoted macros.
    let mut budget = normalized.len().saturating_mul(8).saturating_add(4096);
    while let Some(idx) = rest.find("%{") {
        pattern.push_str(&rest[..idx]);
        pattern.push('*');
        // One macro span under the shared span contract:
        // a nested macro or a balanced quoted closer does
        // not end the wildcard early.
        // First-span scan only, under the shared budget
        // above: rescanning the remaining suffix per
        // wildcard is quadratic in adjacent macro
        // references.
        let span = crate::document::first_macro_span_budgeted(&rest[idx..], &mut budget)
            .0
            .filter(|span| span.span.start == 0);
        match span {
            Some(span) if span.closed && span.exact => rest = &rest[idx + span.span.end..],
            _ => {
                // Unclosed or inexact: the wildcard takes
                // the whole rest, so no suffix after a
                // fallback end is judged as literal text the
                // file must carry.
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
    pattern.replace(ESCAPED_PERCENT, "%")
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
    // The span model owns exactness here too: from the
    // first inexact span on, the value stays literal and
    // unexpanded, so no `%{name}`/`%{version}` inside or
    // after a fallback boundary pins a value the exact
    // boundary might place inside the macro — including a
    // bare macro after an inexact span nested in an exact
    // outer one, whose standing the fallback decides. The
    // exact prefix expands as before.
    if let Some(span) = crate::document::macro_spans(value)
        .iter()
        .find(|span| !span.exact)
    {
        let mut out = expand_known_macros(&value[..span.span.start], name, version);
        out.push_str(&value[span.span.start..]);
        return out;
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(idx) = rest.find(['\\', '%']) {
        if rest[idx..].starts_with('\\') {
            out.push_str(&rest[..idx]);
            // `\%` escapes the percent for both spellings,
            // as in the shared span model: emit the
            // placeholder so neither the braced nor the
            // bare form expands or wildcards; the escape
            // is consumed, like `%%`, and the literal `%`
            // is restored downstream. An escaped backslash
            // is copied whole, leaving a following percent
            // live.
            match rest[idx + 1..].chars().next() {
                Some('%') => {
                    out.push(ESCAPED_PERCENT);
                    rest = &rest[idx + 2..];
                }
                Some('\\') => {
                    out.push_str("\\\\");
                    rest = &rest[idx + 2..];
                }
                _ => {
                    out.push('\\');
                    rest = &rest[idx + 1..];
                }
            }
            continue;
        }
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
/// download or display. A literal `%%` or `\%` comes back as `%`. Unknown
/// macros stay as `%{...}` (braced) or `*` (bare), so a value that
/// still carries either after expansion cannot be downloaded as-is.
pub fn expand_source_value(value: &str, name: Option<&str>, version: Option<&str>) -> String {
    expand_known_macros(value, name, version).replace(ESCAPED_PERCENT, "%")
}

/// Whether a `Source:`/`Patch:` value still carries a macro the spec
/// cannot resolve after expansion: an escaped `%%{...}` or `\%{...}` is a literal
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
    source_value_matcher(value, name, version).matches(file)
}

/// One `Source:`/`Patch:` value with its glob pattern
/// derived: the entry side of the source-files cross-check,
/// matched against a [`SourceFileIndex`] so thousands of
/// entries against thousands of files stay near-linear
/// instead of deriving a pattern per entry/file pair.
/// Doc-hidden seam, not stable API.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceValueMatcher {
    pattern: String,
}

/// Derive the matcher for one entry value with the spec's
/// own `Name:`/`Version:` pinned, exactly as
/// [`source_value_matches_expanded`] judges it.
#[doc(hidden)]
pub fn source_value_matcher(
    value: &str,
    name: Option<&str>,
    version: Option<&str>,
) -> SourceValueMatcher {
    let expanded = expand_known_macros(value, name, version);
    SourceValueMatcher {
        pattern: source_value_glob_pattern(&expanded),
    }
}

impl SourceValueMatcher {
    /// Whether the entry names `file`.
    pub fn matches(&self, file: &str) -> bool {
        glob_match(&self.pattern, file)
    }

    /// The derived glob pattern.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }
}

/// The matcher for the `.obscpio` archive a tarball entry
/// resolves through, or `None` when the entry names no
/// tarball a buildtime service generates. The caller gates
/// on the package carrying a `_service` file, exactly as
/// [`resolves_via_obscpio`] does. Doc-hidden seam.
#[doc(hidden)]
pub fn obscpio_probe_matcher(
    value: &str,
    name: Option<&str>,
    version: Option<&str>,
) -> Option<SourceValueMatcher> {
    let base = url_basename(value);
    let suffix = TARBALL_SUFFIXES
        .iter()
        .find(|suffix| has_suffix_ci(base, suffix))?;
    let stem = &base[..base.len() - suffix.len()];
    Some(source_value_matcher(
        &format!("{stem}.obscpio"),
        name,
        version,
    ))
}

/// The file side of the source-files cross-check, indexed
/// for entry matching: a literal pattern reads the exact
/// map, and a wildcard pattern verifies only the smallest
/// candidate set its literal text names — the files
/// sharing its literal prefix, the files sharing its
/// literal suffix, or the files carrying the rarest
/// n-gram of one of its literal segments, so a segment
/// pattern (`*mid{i}*.tar.gz`, no literal prefix and a
/// suffix every file shares) reads its segment instead of
/// verifying every file per entry. Matching indices cache
/// by pattern, so repeated entries match once. Doc-hidden
/// seam, not stable API.
#[doc(hidden)]
pub struct SourceFileIndex<'a> {
    files: &'a [String],
    exact: HashMap<&'a str, Vec<usize>>,
    /// File indices sorted by name, for prefix ranges.
    sorted: Vec<usize>,
    /// Reversed names with their file index, sorted, for
    /// suffix ranges.
    reversed: Vec<(String, usize)>,
    /// Byte n-grams (length one to three, packed by
    /// `ngram_key`) to the files carrying them, each file
    /// once per n-gram: every file a pattern matches
    /// contains each of its literal segments whole, and
    /// so carries every n-gram of those segments.
    ngrams: HashMap<u32, Vec<usize>>,
    cache: RefCell<HashMap<String, Rc<Vec<usize>>>>,
}

/// Pack a one-to-three-byte n-gram into one map key.
fn ngram_key(ngram: &[u8]) -> u32 {
    let mut key = (ngram.len() as u32) << 24;
    for (at, byte) in ngram.iter().enumerate() {
        key |= u32::from(*byte) << (16 - 8 * at);
    }
    key
}

impl<'a> SourceFileIndex<'a> {
    pub fn new(files: &'a [String]) -> Self {
        let mut exact: HashMap<&str, Vec<usize>> = HashMap::new();
        for (index, file) in files.iter().enumerate() {
            exact.entry(file.as_str()).or_default().push(index);
        }
        let mut sorted: Vec<usize> = (0..files.len()).collect();
        sorted.sort_by(|&a, &b| files[a].cmp(&files[b]));
        let mut reversed: Vec<(String, usize)> = files
            .iter()
            .enumerate()
            .map(|(index, file)| (file.chars().rev().collect(), index))
            .collect();
        reversed.sort();
        let mut ngrams: HashMap<u32, Vec<usize>> = HashMap::new();
        for (index, file) in files.iter().enumerate() {
            let bytes = file.as_bytes();
            for len in 1..=3usize.min(bytes.len()) {
                for window in bytes.windows(len) {
                    let posting = ngrams.entry(ngram_key(window)).or_default();
                    // Indices land in file order, so a
                    // repeated n-gram in one name stands
                    // once: its last entry is this file.
                    if posting.last() != Some(&index) {
                        posting.push(index);
                    }
                }
            }
        }
        SourceFileIndex {
            files,
            exact,
            sorted,
            reversed,
            ngrams,
            cache: RefCell::new(HashMap::new()),
        }
    }

    /// The indices of the files the entry names.
    pub fn matching(&self, matcher: &SourceValueMatcher) -> Rc<Vec<usize>> {
        if let Some(cached) = self.cache.borrow().get(matcher.pattern()) {
            return Rc::clone(cached);
        }
        let matching = Rc::new(self.compute_matching(matcher.pattern()));
        self.cache
            .borrow_mut()
            .insert(matcher.pattern().to_string(), Rc::clone(&matching));
        matching
    }

    /// Whether the entry names any file in the index.
    pub fn any_match(&self, matcher: &SourceValueMatcher) -> bool {
        !self.matching(matcher).is_empty()
    }

    fn compute_matching(&self, pattern: &str) -> Vec<usize> {
        if let Some(literal) = pattern_literal(pattern) {
            return self
                .exact
                .get(literal.as_str())
                .cloned()
                .unwrap_or_default();
        }
        if pattern.bytes().all(|b| b == b'*') {
            return (0..self.files.len()).collect();
        }
        let prefix = pattern_literal_prefix(pattern);
        let suffix = pattern_literal_suffix(pattern);
        let prefix_range = (!prefix.is_empty()).then(|| {
            let start = self
                .sorted
                .partition_point(|&index| self.files[index].as_str() < prefix.as_str());
            let end = self.sorted.partition_point(|&index| {
                let name = self.files[index].as_str();
                name < prefix.as_str() || name.starts_with(prefix.as_str())
            });
            start..end
        });
        let suffix_range = (!suffix.is_empty()).then(|| {
            let reversed_prefix: String = suffix.chars().rev().collect();
            let start = self
                .reversed
                .partition_point(|(name, _)| name.as_str() < reversed_prefix.as_str());
            let end = self.reversed.partition_point(|(name, _)| {
                name.as_str() < reversed_prefix.as_str()
                    || name.starts_with(reversed_prefix.as_str())
            });
            start..end
        });
        // The smallest candidate set verifies: a prefix
        // or suffix range, or the rarest n-gram posting of
        // a literal segment. A segment no file carries
        // whole names no file at all.
        let segments = pattern_literal_segments(pattern);
        let mut posting: Option<&[usize]> = None;
        for segment in &segments {
            let bytes = segment.as_bytes();
            let len = 3usize.min(bytes.len());
            for window in bytes.windows(len) {
                let Some(carriers) = self.ngrams.get(&ngram_key(window)) else {
                    return Vec::new();
                };
                if posting.is_none_or(|best| carriers.len() < best.len()) {
                    posting = Some(carriers);
                }
            }
        }
        enum Candidates<'b> {
            Prefix(std::ops::Range<usize>),
            Suffix(std::ops::Range<usize>),
            Posting(&'b [usize]),
            All,
        }
        let mut candidates = Candidates::All;
        let mut candidate_len = self.files.len();
        if let Some(range) = prefix_range
            && range.len() < candidate_len
        {
            candidate_len = range.len();
            candidates = Candidates::Prefix(range);
        }
        if let Some(range) = suffix_range
            && range.len() < candidate_len
        {
            candidate_len = range.len();
            candidates = Candidates::Suffix(range);
        }
        if let Some(carriers) = posting
            && carriers.len() < candidate_len
        {
            candidates = Candidates::Posting(carriers);
        }
        let candidates: Vec<usize> = match candidates {
            Candidates::Prefix(range) => self.sorted[range].to_vec(),
            Candidates::Suffix(range) => self.reversed[range]
                .iter()
                .map(|&(_, index)| index)
                .collect(),
            Candidates::Posting(carriers) => carriers.to_vec(),
            Candidates::All => (0..self.files.len()).collect(),
        };
        // The longest literal segment filters before the
        // glob verifies, unless a literal end already
        // guarantees it.
        let segment = segments
            .iter()
            .max_by_key(|segment| segment.len())
            .filter(|segment| *segment != &prefix && *segment != &suffix);
        candidates
            .into_iter()
            .filter(|&index| {
                segment.is_none_or(|segment| self.files[index].contains(segment.as_str()))
                    && glob_match(pattern, &self.files[index])
            })
            .collect()
    }
}

/// The literal file name a pattern names exactly, with
/// glob escapes resolved, or `None` when the pattern
/// carries a wildcard or class.
fn pattern_literal(pattern: &str) -> Option<String> {
    let mut literal = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => literal.push(chars.next().unwrap_or('\\')),
            '*' | '?' | '[' => return None,
            _ => literal.push(c),
        }
    }
    Some(literal)
}

/// The literal text a pattern starts with, before its
/// first wildcard or class, escapes resolved: every file
/// it matches starts with this text.
fn pattern_literal_prefix(pattern: &str) -> String {
    let mut prefix = String::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => prefix.push(chars.next().unwrap_or('\\')),
            '*' | '?' | '[' => break,
            _ => prefix.push(c),
        }
    }
    prefix
}

/// The literal text a pattern ends with, after its last
/// wildcard or class, escapes resolved: every file it
/// matches ends with this text.
fn pattern_literal_suffix(pattern: &str) -> String {
    let mut suffix_start = 0;
    let mut chars = pattern.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                let _ = chars.next();
            }
            '*' | '?' | '[' | ']' => suffix_start = at + c.len_utf8(),
            _ => {}
        }
    }
    pattern_literal(&pattern[suffix_start..]).unwrap_or_default()
}

/// The literal runs inside a pattern, escapes resolved:
/// every file it matches contains each run whole. A class
/// interior is no literal run — a file matching `*[abc]*`
/// contains one of the letters, never the class text — and
/// an unterminated `[` is literal.
fn pattern_literal_segments(pattern: &str) -> Vec<String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut at = 0;
    while at < chars.len() {
        match chars[at] {
            '\\' => {
                current.push(chars.get(at + 1).copied().unwrap_or('\\'));
                at += 2;
            }
            '*' | '?' => {
                if !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                at += 1;
            }
            '[' => match class_end(&chars, at) {
                Some(end) => {
                    if !current.is_empty() {
                        segments.push(std::mem::take(&mut current));
                    }
                    at = end;
                }
                None => {
                    current.push('[');
                    at += 1;
                }
            },
            c => {
                current.push(c);
                at += 1;
            }
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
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
pub fn resolves_via_obscpio(
    value: &str,
    name: Option<&str>,
    version: Option<&str>,
    files: &[String],
) -> bool {
    if !files.iter().any(|file| file == "_service") {
        return false;
    }
    let Some(matcher) = obscpio_probe_matcher(value, name, version) else {
        return false;
    };
    files
        .iter()
        .filter(|file| file.ends_with(".obscpio"))
        .any(|file| matcher.matches(file))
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
        // Feed a macro body the way `macro_stack_update`
        // does and report whether it has ended.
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
    fn directive_classification_is_exact_sections_case_insensitive_rest_exact_case() {
        assert_eq!(SectionKind::classify("%PREP"), Some(SectionKind::Prep));
        assert_eq!(
            SectionKind::classify("%Package"),
            Some(SectionKind::Package)
        );
        assert_eq!(
            SectionKind::classify("%filetriggerin"),
            Some(SectionKind::FileTriggerIn)
        );
        assert_eq!(
            SectionKind::classify("%TransFileTriggerPostUn"),
            Some(SectionKind::TransFileTriggerPostUn)
        );
        // Exact: a token merely starting with a section name
        // opens no section.
        assert_eq!(SectionKind::classify("%preparation"), None);
        assert_eq!(SectionKind::classify("%filetriggerjunk"), None);
        assert_eq!(SectionKind::classify("%checks"), None);
        assert!(is_spec_section_directive("%CHANGELOG"));
        assert!(!is_spec_section_directive("%changelogx"));

        // Sections stay case-insensitive; the canonical
        // name is the comparison surface.
        assert_eq!(spec_section_name("%Package"), Some("package"));
        assert_eq!(spec_section_name("%DESCRIPTION"), Some("description"));
        assert_eq!(spec_section_name("%filetriggerfoo"), None);
        assert_eq!(spec_section_name("package"), None);

        // Conditional and parser directives are exact-case,
        // like rpm: %IF / %DEFINE / %GLOBAL are none.
        assert_eq!(
            ConditionalKind::classify("%ifarch"),
            Some(ConditionalKind::IfArch)
        );
        assert!(ConditionalKind::IfArch.is_opener());
        assert!(ConditionalKind::Else.is_branch());
        assert!(ConditionalKind::EndIf.is_closer());
        assert_eq!(ConditionalKind::classify("%ifdef"), None);
        assert_eq!(ConditionalKind::classify("%IfArch"), None);
        assert!(!is_conditional_directive("%IF"));
        assert!(!is_conditional_directive("%ENDIF"));

        assert_eq!(
            ParserDirectiveKind::classify("%global"),
            Some(ParserDirectiveKind::Global)
        );
        assert_eq!(
            ParserDirectiveKind::classify("%bcond_with"),
            Some(ParserDirectiveKind::BcondWith)
        );
        assert_eq!(ParserDirectiveKind::classify("%definex"), None);
        assert_eq!(ParserDirectiveKind::classify("%GLOBAL"), None);
        assert!(!is_parser_directive("%DEFINE"));
        assert!(!is_parser_directive("%Dnl"));

        for (token, kind) in SectionKind::TABLE {
            assert_eq!(kind.as_str(), *token);
            assert_eq!(SectionKind::classify(token), Some(*kind));
        }
    }

    #[test]
    fn provided_macro_classification_is_the_rpm_fact_table() {
        use ProvidedMacroExpansion::{Aborts, Empty, Text};
        use ProvidedMacroOrigin::{Builtin, MacroFile};

        // Exact and exact-case, token and bare name alike;
        // a `%`-prefixed token is no bare name.
        assert_eq!(
            ProvidedMacroKind::classify("%lua"),
            Some(ProvidedMacroKind::Lua)
        );
        assert_eq!(
            ProvidedMacroKind::classify_name("lua"),
            Some(ProvidedMacroKind::Lua)
        );
        assert_eq!(ProvidedMacroKind::classify_name("%lua"), None);
        assert_eq!(ProvidedMacroKind::classify("lua"), None);
        assert_eq!(ProvidedMacroKind::classify("%LUA"), None);
        assert_eq!(ProvidedMacroKind::classify_name("Lua"), None);
        assert_eq!(
            ProvidedMacroKind::classify_name("P"),
            Some(ProvidedMacroKind::Patch)
        );
        assert_eq!(ProvidedMacroKind::classify_name("p"), None);

        // Unknown names are no guess: `%discard` is not
        // rpm-provided, the `%bcond` family is the parser
        // directive model, and config/tag names are the
        // consumer's definedness judgement.
        for unknown in [
            "discard",
            "bcond",
            "bcond_with",
            "bcond_without",
            "include",
            "autopatch",
            "autosetup",
            "find_lang",
            "make_build",
            "buildroot",
            "suse_version",
            "_prefix",
            "name",
            "version",
            "SOURCE0",
            "luax",
            "",
        ] {
            assert_eq!(
                ProvidedMacroKind::classify_name(unknown),
                None,
                "{unknown} is not rpm-provided"
            );
        }

        // The table is rpm's built-in macro functions plus
        // the macro-file spec-use macros, no duplicates,
        // every kind round-tripping through its name.
        let kinds: Vec<_> = ProvidedMacroKind::iter().collect();
        assert_eq!(kinds.len(), 43);
        let mut names: Vec<_> = kinds.iter().map(|kind| kind.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), kinds.len());
        for kind in &kinds {
            assert_eq!(ProvidedMacroKind::classify_name(kind.name()), Some(*kind));
        }

        // The full name-to-kind list, so a same-property
        // name swap (`lower`/`upper`, `P`/`S`) cannot pass.
        let expected: [(&str, ProvidedMacroKind); 43] = [
            ("P", ProvidedMacroKind::Patch),
            ("S", ProvidedMacroKind::Source),
            ("basename", ProvidedMacroKind::Basename),
            ("define", ProvidedMacroKind::Define),
            ("dirname", ProvidedMacroKind::Dirname),
            ("dnl", ProvidedMacroKind::Dnl),
            ("dump", ProvidedMacroKind::Dump),
            ("echo", ProvidedMacroKind::Echo),
            ("error", ProvidedMacroKind::Error),
            ("exists", ProvidedMacroKind::Exists),
            ("expand", ProvidedMacroKind::Expand),
            ("expr", ProvidedMacroKind::Expr),
            ("getconfdir", ProvidedMacroKind::GetConfDir),
            ("getenv", ProvidedMacroKind::GetEnv),
            ("getncpus", ProvidedMacroKind::GetNCpus),
            ("global", ProvidedMacroKind::Global),
            ("gsub", ProvidedMacroKind::Gsub),
            ("len", ProvidedMacroKind::Len),
            ("load", ProvidedMacroKind::Load),
            ("lower", ProvidedMacroKind::Lower),
            ("lua", ProvidedMacroKind::Lua),
            ("macrobody", ProvidedMacroKind::MacroBody),
            ("quote", ProvidedMacroKind::Quote),
            ("rep", ProvidedMacroKind::Rep),
            ("reverse", ProvidedMacroKind::Reverse),
            ("rpmversion", ProvidedMacroKind::RpmVersion),
            ("shescape", ProvidedMacroKind::ShEscape),
            ("shrink", ProvidedMacroKind::Shrink),
            ("sub", ProvidedMacroKind::Sub),
            ("suffix", ProvidedMacroKind::Suffix),
            ("trace", ProvidedMacroKind::Trace),
            ("u2p", ProvidedMacroKind::U2p),
            ("uncompress", ProvidedMacroKind::Uncompress),
            ("undefine", ProvidedMacroKind::Undefine),
            ("upper", ProvidedMacroKind::Upper),
            ("url2path", ProvidedMacroKind::Url2Path),
            ("verbose", ProvidedMacroKind::Verbose),
            ("warn", ProvidedMacroKind::Warn),
            ("defined", ProvidedMacroKind::Defined),
            ("nil", ProvidedMacroKind::Nil),
            ("undefined", ProvidedMacroKind::Undefined),
            ("with", ProvidedMacroKind::With),
            ("without", ProvidedMacroKind::Without),
        ];
        for (name, kind) in expected {
            assert_eq!(ProvidedMacroKind::classify_name(name), Some(kind));
            assert_eq!(kind.name(), name);
            assert_eq!(kind.as_str(), format!("%{name}"));
            assert_eq!(ProvidedMacroKind::classify(kind.as_str()), Some(kind));
        }

        // Origin partition: only the macro-file five are
        // redefinable; every builtin refuses redefinition.
        let macro_file: Vec<_> = kinds
            .iter()
            .filter(|kind| kind.origin() == MacroFile)
            .map(|kind| kind.name())
            .collect();
        assert_eq!(
            macro_file,
            ["defined", "nil", "undefined", "with", "without"]
        );
        assert_eq!(ProvidedMacroKind::Lua.origin(), Builtin);

        // Expansion partition: the empty forms act or
        // discard and leave no text; `%error` aborts;
        // `%verbose` with no argument expands to the
        // verbosity level, so it is text; the defined
        // family expands to `0`/`1` text.
        let empty: Vec<_> = kinds
            .iter()
            .filter(|kind| kind.expansion() == Empty)
            .map(|kind| kind.name())
            .collect();
        assert_eq!(
            empty,
            [
                "define", "dnl", "dump", "echo", "global", "load", "trace", "undefine", "warn",
                "nil",
            ]
        );
        assert_eq!(ProvidedMacroKind::Error.expansion(), Aborts);
        assert_eq!(ProvidedMacroKind::Verbose.expansion(), Text);
        assert_eq!(ProvidedMacroKind::Defined.expansion(), Text);
        assert_eq!(ProvidedMacroKind::Expand.expansion(), Text);

        // Argument-expansion partition: `%dnl`, `%verbose`,
        // `%nil`, `%lua` code, and a plain `%define` body
        // are not macro-expanded; `%global`'s body is.
        let unexpanded: Vec<_> = kinds
            .iter()
            .filter(|kind| !kind.expands_argument())
            .map(|kind| kind.name())
            .collect();
        assert_eq!(unexpanded, ["define", "dnl", "lua", "verbose", "nil"]);
        assert!(ProvidedMacroKind::Global.expands_argument());
        assert!(ProvidedMacroKind::Echo.expands_argument());

        // Newline partition: output unbounded by the
        // expanded argument only from lua, the environment,
        // a macro body, and `%expand` re-expanding a
        // `%%`-escaped form its expanded argument only
        // names. `%expr` is not in it: a string literal's
        // `\n` stays literal in the result.
        let newline: Vec<_> = kinds
            .iter()
            .filter(|kind| kind.may_introduce_newline())
            .map(|kind| kind.name())
            .collect();
        assert_eq!(newline, ["expand", "getenv", "lua", "macrobody"]);
        assert!(!ProvidedMacroKind::Expr.may_introduce_newline());
    }

    #[test]
    fn kind_enumeration_round_trips_over_the_one_table() {
        // Enumeration is the table: every kind classifies
        // from its token, names are bare, no duplicates.
        let sections: Vec<_> = SectionKind::iter().collect();
        assert_eq!(sections.len(), SectionKind::TABLE.len());
        for kind in &sections {
            assert_eq!(SectionKind::classify(kind.as_str()), Some(*kind));
            assert_eq!(kind.name(), &kind.as_str()[1..]);
        }
        let mut names: Vec<_> = sections.iter().map(|kind| kind.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), sections.len());

        let conditionals: Vec<_> = ConditionalKind::iter().collect();
        assert_eq!(conditionals.len(), ConditionalKind::TABLE.len());
        for kind in &conditionals {
            assert_eq!(ConditionalKind::classify(kind.as_str()), Some(*kind));
            assert_eq!(kind.name(), &kind.as_str()[1..]);
            // Exactly one of opener/branch/closer.
            let roles = [kind.is_opener(), kind.is_branch(), kind.is_closer()]
                .iter()
                .filter(|role| **role)
                .count();
            assert_eq!(roles, 1, "{kind:?}");
        }
        // rpm has no `%elifnarch` / `%elifnos` branch (only
        // `%elif` / `%elifarch` / `%elifos`): both tokens are
        // not conditionals and fall through to `%else`.
        assert_eq!(ConditionalKind::classify("%elifnarch"), None);
        assert_eq!(ConditionalKind::classify("%elifnos"), None);
        assert_eq!(ConditionalKind::classify_name("elifnarch"), None);
        assert_eq!(ConditionalKind::classify_name("elifnos"), None);
        assert!(!is_conditional_directive("%elifnarch"));
        // Macro-defined and glued openers are conditional
        // directives, never native kinds.
        assert_eq!(ConditionalKind::classify("%ifpython2"), None);
        assert!(is_conditional_directive("%ifpython2"));
        assert!(is_conditional_directive("%if0%{?fedora}"));
        assert!(is_conditional_directive("%ifarch%{?unknown}"));
        assert!(is_conditional_directive("%ifup"));
        assert!(is_conditional_directive("%elif0%{?fedora}"));
        assert!(is_conditional_directive("%elifarch%{?unknown}"));
        for literal in [
            "%if(0)",
            "%if.foo",
            "%if-1",
            "%elif(0)",
            "%elif.foo",
            "%elif-1",
        ] {
            assert_eq!(conditional_opener(literal), None, "{literal}");
            assert!(!is_conditional_directive(literal), "{literal}");
        }
        assert_eq!(
            conditional_opener("%ifpython311")
                .map(|opener| (opener.macro_defined, opener.known_macro)),
            Some((true, true))
        );
        assert_eq!(
            conditional_opener("%ifpycache").map(|opener| opener.known_macro),
            Some(true)
        );
        assert_eq!(
            conditional_opener("%if_python_kind").map(|opener| opener.known_macro),
            Some(true)
        );
        assert_eq!(
            conditional_opener("%iffoo").map(|opener| (opener.macro_defined, opener.known_macro)),
            Some((true, false))
        );
        assert_eq!(
            conditional_opener("%ifarch%{?unknown}")
                .map(|opener| (opener.kind, opener.macro_defined)),
            Some((ConditionalKind::IfArch, false))
        );
        assert_eq!(conditional_opener("%IF"), None);
        assert_eq!(conditional_opener("%ifPython2"), None);
        assert_eq!(conditional_opener("%else"), None);
        assert!(!is_conditional_directive("%elifnos"));

        let directives: Vec<_> = ParserDirectiveKind::iter().collect();
        assert_eq!(directives.len(), ParserDirectiveKind::TABLE.len());
        for kind in &directives {
            assert_eq!(ParserDirectiveKind::classify(kind.as_str()), Some(*kind));
            assert_eq!(kind.name(), &kind.as_str()[1..]);
        }
        assert_eq!(
            ParserDirectiveKind::classify("%load"),
            Some(ParserDirectiveKind::Load)
        );
        assert_eq!(ParserDirectiveKind::classify("%Load"), None);
    }

    #[test]
    fn macro_definition_parsing_judges_options_and_forms() {
        let plain = parse_macro_definition("%define flavor vanilla").expect("plain");
        assert_eq!(plain.kind, ParserDirectiveKind::Define);
        assert_eq!(plain.name, "flavor");
        assert_eq!(plain.body, "vanilla");
        assert!(!plain.global && !plain.expand_at_definition);
        assert_eq!(plain.options, None);

        let global = parse_macro_definition("%global flavor vanilla").expect("global");
        assert_eq!(global.kind, ParserDirectiveKind::Global);
        assert!(global.global && global.expand_at_definition);

        // Options: separate, combined, glued to keyword/name.
        for line in [
            "%define -e -g flavor vanilla",
            "%define -eg flavor vanilla",
            "%define-eg flavor vanilla",
            "%define -egflavor vanilla",
        ] {
            let def = parse_macro_definition(line).expect(line);
            assert_eq!(def.name, "flavor", "{line}");
            assert!(def.global && def.expand_at_definition, "{line}");
        }
        let expand_only = parse_macro_definition("%define -e flavor vanilla").expect("-e");
        assert!(!expand_only.global && expand_only.expand_at_definition);

        // Parametric: options spec, body after the list.
        let param = parse_macro_definition("%define greet(n:) hello %{-n*}").expect("param");
        assert_eq!(param.name, "greet");
        assert_eq!(param.options, Some("n:"));
        assert_eq!(param.body, "hello %{-n*}");
        assert_eq!(parse_macro_definition("%define greet(n: hello"), None);

        // The name readers judge the same head without
        // scanning the parametric list: the exact reader
        // counts a parametric spelling only when a closer
        // stands after its `(`, decided by the line's last
        // `)`, and the may-set reader names the target of
        // an unclosed spelling too.
        for line in [
            "%define flavor vanilla",
            "%define -eg flavor vanilla",
            "%global flavor vanilla",
            "%define greet(n:) hello",
            "%define greet( hello )",
            "  %define greet(n: hello",
            "%define 9lives x",
            "%definefoo bar",
            "%DEFINE flavor vanilla",
        ] {
            assert_eq!(
                macro_definition_name(line, line.rfind(')')),
                parse_macro_definition(line).map(|def| def.name),
                "{line}"
            );
        }
        assert_eq!(
            macro_definition_may_set_name("%define greet(n: hello"),
            Some("greet")
        );
        assert_eq!(
            macro_definition_argument_may_set_name("greet(n: hello", false),
            Some("greet")
        );
        assert_eq!(macro_definition_may_set_name("%define 9lives x"), None);

        // Exact-case and exact keyword; malformed separator
        // (form feed) is no definition; bad names neither.
        assert_eq!(parse_macro_definition("%DEFINE flavor vanilla"), None);
        assert_eq!(parse_macro_definition("%definefoo bar"), None);
        assert_eq!(parse_macro_definition("%define\u{c}flavor vanilla"), None);
        assert_eq!(parse_macro_definition("%define 9lives x"), None);
        assert_eq!(parse_macro_definition("%define"), None);
        assert_eq!(parse_macro_definition("Name: flavor"), None);

        // Brace argument form judges the same reading.
        let brace = parse_macro_definition_argument("-g flavor vanilla", false).expect("brace");
        assert_eq!(brace.name, "flavor");
        assert!(brace.global && brace.expand_at_definition);
        let brace_global =
            parse_macro_definition_argument("flavor vanilla", true).expect("brace global");
        assert_eq!(brace_global.kind, ParserDirectiveKind::Global);

        // skip_define_options stops at a non-option dash run.
        let skipped = skip_define_options(" -e -x flavor");
        assert_eq!(skipped.rest, "-x flavor");
        assert!(skipped.expand && !skipped.global);

        // Undefinition: extra separated words still count,
        // glued trailing text does not.
        assert_eq!(parse_macro_undefinition("%undefine flavor"), Some("flavor"));
        assert_eq!(
            parse_macro_undefinition("%undefine flavor extra"),
            Some("flavor")
        );
        assert_eq!(parse_macro_undefinition("%undefine flavor!"), None);
        assert_eq!(parse_macro_undefinition("%UNDEFINE flavor"), None);
        assert_eq!(parse_macro_undefinition("%undefine 9lives"), None);

        // Whitespace indent (form feed / VT included, as the
        // document model reads it) still defines; the
        // separator after the keyword stays space/tab only.
        let indented = parse_macro_definition("\u{c}%global flavor vanilla").expect("FF indent");
        assert_eq!(indented.name, "flavor");
        assert!(parse_macro_definition("\u{b} %define flavor vanilla").is_some());
        assert_eq!(
            parse_macro_undefinition("\u{c}%undefine flavor"),
            Some("flavor")
        );
    }

    #[test]
    fn parse_spec_reads_case_insensitive_sections_and_exact_case_conditionals() {
        // One classification everywhere: an uppercase section
        // ends the preamble and %PACKAGE reopens one, while
        // an uppercase conditional guards nothing — %IFARCH
        // is no conditional in rpm, so its Requires: is
        // unguarded. The exact-case %ifarch form guards.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%IFARCH x86_64\nRequires: bar\n%EndIf\n%DESCRIPTION\nRequires: prose\n%PACKAGE devel\nRequires: baz\n%CHECK\nmake test\n%CHANGELOG\n- entry\n",
        );
        assert_eq!(info.requires, ["bar", "baz"]);
        assert_eq!(info.requires_conditional, [false, false]);
        assert_eq!(info.subpackages, ["foo-devel"]);
        assert!(info.has_check);
        assert!(info.has_changelog);
        let info = parse_spec("Name: foo\n%ifarch x86_64\nRequires: bar\n%endif\n");
        assert_eq!(info.requires_conditional, [true]);
        assert_eq!(
            extract_spec_version("%DESCRIPTION\nVersion: 9.9\n%PACKAGE\nVersion: 1.0\n"),
            Some("1.0".to_string())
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
    fn parse_spec_records_every_dependency_tag_typed() {
        use crate::capability::{NamespaceKind, RichDependency};
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\nPreReq: /bin/sh\nSupplements: packageand(a:b:c), modalias(pci:v*d*)\nConflicts: otherproviders(foo-branding), oldfoo < 1.0\nRecommends: foo-doc\nSuggests: foo-extra\nEnhances: foo-base\nObsoletes: oldfoo\nOrderWithRequires: foo-helper\nBuildConflicts: badtool\nBuildPreReq: gcc\n%ifarch x86_64\nBuildRequires: arch-tool\nSupplements: arch-extra\n%endif\nBuildRequires: pkgconfig\nProvides: foo-bar = 2.0\n%if 0%{?sle_version}\nProvides: guarded-provides\n%endif\n",
        );
        // PreReq records distinct from Requires, typed plain.
        assert!(info.requires.is_empty());
        assert_eq!(info.prerequires.len(), 1);
        assert_eq!(info.prerequires[0].text, "/bin/sh");
        assert!(!info.prerequires[0].conditional);
        assert_eq!(
            info.prerequires[0]
                .dependency
                .as_ref()
                .map(ToString::to_string),
            Some("/bin/sh".to_string())
        );
        // Zypp spellings convert tag-aware in Supplements.
        assert_eq!(info.supplements.len(), 3);
        assert!(matches!(
            info.supplements[0].dependency,
            Some(RichDependency::And(_))
        ));
        assert_eq!(
            info.supplements[0]
                .dependency
                .as_ref()
                .map(ToString::to_string),
            Some("(a and b and c)".to_string())
        );
        assert!(matches!(
            info.supplements[1].dependency,
            Some(RichDependency::Namespace {
                kind: NamespaceKind::Modalias,
                ..
            })
        ));
        assert!(info.supplements[2].conditional);
        assert_eq!(info.supplements[2].text, "arch-extra");
        // otherproviders converts in Conflicts alone.
        assert!(matches!(
            info.conflicts[0].dependency,
            Some(RichDependency::OtherProviders(_))
        ));
        assert_eq!(info.conflicts[1].text, "oldfoo < 1.0");
        assert!(info.conflicts[1].dependency.is_some());
        // Sibling dependency tags record, none dropped.
        assert_eq!(info.recommends[0].text, "foo-doc");
        assert_eq!(info.suggests[0].text, "foo-extra");
        assert_eq!(info.enhances[0].text, "foo-base");
        assert_eq!(info.obsoletes[0].text, "oldfoo");
        assert_eq!(info.order_with_requires[0].text, "foo-helper");
        assert_eq!(info.build_conflicts[0].text, "badtool");
        assert_eq!(info.build_prerequires[0].text, "gcc");
        for list in [
            &info.recommends,
            &info.suggests,
            &info.enhances,
            &info.obsoletes,
            &info.order_with_requires,
            &info.build_conflicts,
            &info.build_prerequires,
        ] {
            assert_eq!(list.len(), 1);
            assert!(list[0].dependency.is_some());
            assert!(!list[0].conditional);
        }
        // Conditionality mirrors requires: guarded true,
        // unguarded false, order kept.
        assert_eq!(info.build_requires, ["arch-tool", "pkgconfig"]);
        assert_eq!(info.build_requires_conditional, [true, false]);
        assert_eq!(info.provides, ["foo-bar = 2.0", "guarded-provides"]);
        assert_eq!(info.provides_conditional, [false, true]);
    }

    #[test]
    fn parse_spec_dependency_lists_split_and_keep_unjudged() {
        let info = parse_spec(
            "Name: foo\nVersion: 2.0\nConflicts: a b >= 1.0, (c or d), e|f, %{?with_x:g} # note\nSupplements: packageand(), %{name}-lang\nRecommends(post): foo-doc\n",
        );
        let texts: Vec<&str> = info.conflicts.iter().map(|d| d.text.as_str()).collect();
        assert_eq!(texts, ["a", "b >= 1.0", "(c or d)", "e|f", "%{?with_x:g}"]);
        assert!(info.conflicts[..4].iter().all(|d| d.dependency.is_some()));
        // Macro-bearing and malformed values stay recorded
        // unjudged, never dropped.
        assert!(info.conflicts[4].dependency.is_none());
        assert_eq!(info.supplements.len(), 2);
        assert_eq!(info.supplements[0].text, "packageand()");
        assert!(info.supplements[0].dependency.is_none());
        // %name expands as in Requires.
        assert_eq!(info.supplements[1].text, "foo-lang");
        assert!(info.supplements[1].dependency.is_some());
        // Qualified weak-dependency tag reads as its tag.
        assert_eq!(info.recommends[0].text, "foo-doc");
        // Empty comma segments record unjudged, glued
        // bounds stay with their dep, tags read
        // case-insensitively.
        let info = parse_spec("Name: foo\nconflicts: a,,b>=1 c >=2 d>= 3\n");
        let texts: Vec<&str> = info.conflicts.iter().map(|d| d.text.as_str()).collect();
        assert_eq!(texts, ["a", "", "b>=1", "c >=2", "d>= 3"]);
        assert!(info.conflicts[1].dependency.is_none());
        // A pipe attached to either side is one `Or`
        // entry through the tag parser, never a detached
        // standalone side; an expression-macro bound
        // stays one recorded entry.
        for value in ["a| b", "a |b"] {
            let info = parse_spec(&format!("Name: foo\nConflicts: {value}\n"));
            assert_eq!(info.conflicts.len(), 1, "{value:?}");
            assert_eq!(info.conflicts[0].text, value);
            assert_eq!(
                info.conflicts[0]
                    .dependency
                    .as_ref()
                    .map(ToString::to_string)
                    .as_deref(),
                Some("(a or b)"),
                "{value:?}"
            );
        }
        let info = parse_spec("Name: foo\nConflicts: foo >= %[%{major} + 1]\n");
        assert_eq!(info.conflicts.len(), 1);
        assert_eq!(info.conflicts[0].text, "foo >= %[%{major} + 1]");
        assert!(matches!(
            info.conflicts[0].dependency,
            Some(RichDependency::MacroCapability(_))
        ));
        // A macro-bearing legacy spelling records typed
        // with the bound normalised, atoms unexpanded.
        let info = parse_spec("Name: foo\nConflicts: %{helper} =< %{version}\n");
        assert_eq!(info.conflicts.len(), 1);
        assert_eq!(
            info.conflicts[0]
                .dependency
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("%{helper} <= %{version}")
        );
    }

    #[test]
    fn spec_info_merge_unions_dependency_tags() {
        let mut base = parse_spec(
            "Name: foo\nVersion: 2.0\nSupplements: a\nBuildRequires: gcc\nProvides: foo-x\n",
        );
        let other = parse_spec(
            "Name: foo-doc\nVersion: 2.0\nSupplements: b\nConflicts: c\n%ifarch x86_64\nBuildRequires: arch-tool\n%endif\n",
        );
        base.merge(other);
        let texts: Vec<&str> = base.supplements.iter().map(|d| d.text.as_str()).collect();
        assert_eq!(texts, ["a", "b"]);
        assert_eq!(base.conflicts[0].text, "c");
        assert_eq!(base.build_requires, ["gcc", "arch-tool"]);
        assert_eq!(base.build_requires_conditional, [false, true]);
        assert_eq!(base.provides_conditional, [false]);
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
    fn parse_spec_expands_name_macro_at_package_declaration() {
        // The `%name` macro is whatever stands when the
        // `%package` line is read: a redefinition between the
        // `Name:` tag and the declaration changes the built
        // name, a later one does not reach back, and the
        // suffix form still names off the main package.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%package -n %{name}-doc\nSummary: doc\n%global name bar\n%package -n %{name}-devel\nSummary: devel\n%package tools\nSummary: tools\n%changelog\n",
        );
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.subpackages, ["foo-doc", "bar-devel", "foo-tools"]);
        // `%define` and the bare spelling resolve the same way.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%define name bar\n%package -n %name-devel\nSummary: devel\n%changelog\n",
        );
        assert_eq!(info.subpackages, ["bar-devel"]);
        // A definition before the tag is overwritten by it.
        let info = parse_spec(
            "%global name bar\nName: foo\nVersion: 1.0\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
        );
        assert_eq!(info.subpackages, ["foo-devel"]);
    }

    #[test]
    fn parse_spec_unjudged_name_macro_stays_macro_bearing() {
        // A redefinition the literal model cannot judge — a
        // conditional one, an `%undefine`, an included file
        // that may define it — leaves the declaration
        // macro-bearing, so a consumer reports it unjudged
        // instead of substituting the original tag.
        for spec in [
            "Name: foo\nVersion: 1.0\n%if 0\n%global name bar\n%endif\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
            "Name: foo\nVersion: 1.0\n%undefine name\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
            "Name: foo\nVersion: 1.0\n%include macros.inc\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
            "Name: foo\nVersion: 1.0\n%global name %{nil}bar\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
        ] {
            let info = parse_spec(spec);
            assert_eq!(info.subpackages.len(), 1, "{spec}");
            assert!(
                info.subpackages[0].contains('%'),
                "{spec}: {:?}",
                info.subpackages
            );
        }
    }

    #[test]
    fn parse_spec_expands_name_macro_in_requires_and_provides_at_read_position() {
        // Dep values expand the macro as it stands where
        // they are read, like `%package -n` names: a
        // redefinition before them renames the dep, and an
        // unjudged redefinition leaves it macro-bearing.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%global name bar\nRequires: %{name}-devel\nProvides: %name-tools = 1.0\n%changelog\n",
        );
        assert_eq!(info.requires, ["bar-devel"]);
        assert_eq!(info.provides, ["bar-tools = 1.0"]);
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%if 0\n%global name bar\n%endif\nRequires: %{name}-devel\n%changelog\n",
        );
        assert_eq!(info.requires, ["%{name}-devel"]);
    }

    #[test]
    fn parse_spec_indirect_name_redefinition_stays_macro_bearing() {
        // A definition whose body redefines `name` when
        // invoked, and a brace/expand spelling defining it
        // inline, leave later declarations unjudged instead
        // of definite under the original tag.
        for spec in [
            "Name: foo\nVersion: 1.0\n%define rename %global name bar\n%rename\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
            "Name: foo\nVersion: 1.0\n%{expand:%global name bar}\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
            "Name: foo\nVersion: 1.0\n%{global:name bar}\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
            "Name: foo\nVersion: 1.0\n%{expand:%global  name bar}\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
            "Name: foo\nVersion: 1.0\n%{global: name bar}\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
        ] {
            let info = parse_spec(spec);
            assert_eq!(info.subpackages, ["%{name}-devel"], "{spec}");
        }
        // The joined flag spelling is a suffix argument to
        // rpm, not the `-n` flag.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n%package -n%{name}-devel\nSummary: devel\n%changelog\n",
        );
        assert_eq!(info.subpackages, ["foo--nfoo-devel"]);
        // A comment mentioning a redefinition still
        // executes in rpm, so it leaves the declaration
        // unjudged; an escaped percent names no macro.
        let info = parse_spec(
            "Name: foo\nVersion: 1.0\n# %global name bar\nRequires: %%name-tools\n%package -n %{name}-devel\nSummary: devel\n%changelog\n",
        );
        assert_eq!(info.subpackages, ["%{name}-devel"]);
        assert_eq!(info.requires, ["%%name-tools"]);
    }

    #[test]
    fn parse_spec_marks_a_conditional_main_name() {
        let info = parse_spec("%if 0%{?with_bar}\nName: bar\n%else\nName: foo\n%endif\n");
        assert_eq!(info.name.as_deref(), Some("bar"));
        assert!(info.name_conditional);
        let info = parse_spec("Name: foo\n%if 0\nName: bar\n%endif\n");
        assert!(!info.name_conditional);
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
    fn parse_spec_keeps_negated_conditional_declaration_values() {
        // The negated conditional in a declaration value
        // stands as written in either marker order, bare
        // form included: the entry is collected whole,
        // never dropped or mangled.
        let info = parse_spec(
            "Name: demo\nVersion: 1\nSource0: demo%{?!flavor:-plain}.tar.gz\nSource1: demo%{!?flavor:-plain}.tar.gz\nSource2: demo%{?!flavor}.tar.gz\nPatch0: fix%{?!flavor:-plain}.patch\n",
        );
        assert_eq!(
            info.sources,
            [
                "demo%{?!flavor:-plain}.tar.gz",
                "demo%{!?flavor:-plain}.tar.gz",
                "demo%{?!flavor}.tar.gz",
            ]
        );
        assert_eq!(info.patches, ["fix%{?!flavor:-plain}.patch"]);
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
    fn source_value_matches_walks_adjacent_macros() {
        // Adjacent references each wildcard once; the
        // first-span scan keeps the walk linear.
        let value = "%{a}".repeat(200) + "-1.0.tar.gz";
        let file = "x".repeat(200) + "-1.0.tar.gz";
        assert!(source_value_matches(&value, &file));
        assert!(!source_value_matches(&value, "other-2.0.tar.gz"));
    }

    #[test]
    fn source_file_index_matches_the_pairwise_reading() {
        // Every pattern shape the index accelerates —
        // literal, prefix, suffix, class, segment scan,
        // all-wildcard — names exactly the files the
        // pairwise matcher names.
        let files: Vec<String> = [
            "foo-1.0.tar.gz",
            "foo-2.0.tar.gz",
            "bar-1.0.tar.gz",
            "foo.patch",
            "fix-crash.patch",
            "README.md",
            "foo-%{version}.tar.gz",
            "a1.txt",
            "a2.txt",
            "ab.txt",
            "a",
            "xbx",
            "xmid1y.tar.gz",
            "xmid2y.tar.gz",
            "x\u{fc}\u{f1}y.tar.gz",
        ]
        .iter()
        .map(|name| name.to_string())
        .collect();
        let index = SourceFileIndex::new(&files);
        for value in [
            "foo-1.0.tar.gz",
            "%{name}-%{version}.tar.gz",
            "%{name}-%{other}.tar.gz",
            "foo-%{version}.tar.gz",
            "foo-%%{version}.tar.gz",
            "%{other}.patch",
            "%.patch",
            "%{other}",
            "a?.txt",
            "a[12].txt",
            "a[!1].txt",
            "*[abc]*",
            "?[a-c]?",
            "%{other}mid1%{other}.tar.gz",
            "%{other}mid%{other}.tar.gz",
            "%{other}zz%{other}.tar.gz",
            "%{other}q%{other}",
            "x%{other}y.tar.gz",
            "%{other}\u{fc}\u{f1}%{other}.tar.gz",
            "%{other}mid\\*%{other}",
            "https://example.com/foo-1.0.tar.gz?download=1",
            "missing.tar.gz",
        ] {
            let matcher = source_value_matcher(value, Some("foo"), Some("1.0"));
            let mut indexed: Vec<&str> = index
                .matching(&matcher)
                .iter()
                .map(|&at| files[at].as_str())
                .collect();
            indexed.sort_unstable();
            let mut pairwise: Vec<&str> = files
                .iter()
                .filter(|file| source_value_matches_expanded(value, file, Some("foo"), Some("1.0")))
                .map(|file| file.as_str())
                .collect();
            pairwise.sort_unstable();
            assert_eq!(indexed, pairwise, "{value}");
        }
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
        // Bare conditional numbers read in either marker
        // order, as the tag scanner reads them.
        for line in [
            "Patch%?n: a.patch",
            "Patch%!?n: a.patch",
            "Patch%?!n: a.patch",
        ] {
            let definition = numbered_tag_definition(line, "Patch").unwrap();
            assert!(matches!(definition.number, TagNumber::Macro), "{line}");
        }
        assert_eq!(definition.value, "a.patch");
        let definition = numbered_tag_definition("Patch0: a.patch \\", "Patch").unwrap();
        assert_eq!(definition.value, "a.patch");
        let definition = numbered_tag_definition("Patch%{n}: a.patch # fix", "Patch").unwrap();
        assert_eq!(definition.value, "a.patch");
        assert!(numbered_tag_definition("Patchfoo: a.patch", "Patch").is_none());
        assert!(numbered_tag_definition("Patch 1: a.patch", "Patch").is_none());
    }

    #[test]
    fn parse_spec_and_version_ignore_macro_body_lines() {
        let info = parse_spec(
            "%define body %{expand:\n%changelog\n%package sub\nPatch9: inside.patch\n%if 1\n}\nName: foo\nVersion: 1.0\nPatch0: a.patch\nRequires: bar\n%endif\n",
        );
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.version.as_deref(), Some("1.0"));
        assert_eq!(info.patches, vec!["a.patch".to_string()]);
        assert!(info.subpackages.is_empty());
        assert!(!info.has_changelog);
        assert_eq!(info.requires_conditional, vec![false]);
        assert_eq!(
            extract_spec_version(
                "%define body %{expand:\n%changelog\nVersion: 9.9\n}\nVersion: 1.0\n"
            )
            .as_deref(),
            Some("1.0")
        );
        // A quoted closer in a macro number ends nothing
        // early, like every other span scan.
        let definition =
            numbered_tag_definition("Patch%{expand:'}'}: a.patch", "Patch").expect("definition");
        assert_eq!(definition.value, "a.patch");
        // A straddling quoted closer ends the macro number
        // where the document span model ends the span: the
        // quote after it is junk before the colon, never
        // part of a longer macro number swallowing the
        // next expansion.
        assert!(numbered_tag_definition("Patch%{expand:'}'%{n}: a.patch", "Patch").is_none());
        assert!(numbered_tag_definition("Patch(post): a.patch", "Patch").is_none());
    }

    #[test]
    fn source_value_macro_spans_follow_the_shared_quote_model() {
        // A balanced quoted closer and a nested macro are
        // one span to wildcard, not a span ending at the
        // first `}`.
        assert!(source_value_matches(
            "%{expand:'}'}foo.tar.gz",
            "xfoo.tar.gz"
        ));
        assert!(source_value_matches(
            "%{?with_x:%{name}}-1.tar.gz",
            "foo-1.tar.gz"
        ));
        // Adjacent quoted-closer macros wildcard one span
        // at a time under one shared quote-simulation
        // budget: resetting it per macro rescans the
        // remaining suffix per span, quadratic in the
        // number of macros.
        let value = format!("{}.tar.gz", "%{x:\"}\"}".repeat(32_000));
        let started = std::time::Instant::now();
        assert!(source_value_matches(&value, "x.tar.gz"));
        #[cfg(not(debug_assertions))]
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "source glob quoted-closer walk took {:?}",
            started.elapsed()
        );
        #[cfg(debug_assertions)]
        let _ = started;
    }

    #[test]
    fn inexact_spans_fail_closed_in_span_consumers() {
        // Repeated reactive quotes exhaust the quote
        // budget; the straddling quote then reads inert and
        // the span closes at the fallback end. No consumer
        // judges by that end.
        let repeated = "'{'".repeat(100);
        // A macro number read under the fallback is
        // refused, never numbered by the fallback colon.
        let line = format!("Patch%{{expand:{repeated}'}} ; echo '}}: a.patch");
        assert!(numbered_tag_definition(&line, "Patch").is_none(), "{line}");
        assert!(parse_tag_line(&line).is_none(), "{line}");
        // The source glob wildcards the whole rest after an
        // inexact span: no suffix past the fallback end is
        // literal text the file must carry.
        let value = format!("%{{expand:{repeated}'}} ; echo '}}-1.0.tar.gz");
        assert!(
            source_value_matches(&value, "anything-9.9.tar.gz"),
            "{value}"
        );
        // Name/version pinning does not expand inside or
        // after an inexact span, and the value stays
        // unresolved instead of pinning a fallback reading.
        let value = format!("%{{expand:{repeated}'}} ; echo '}}-%{{version}}.tar.gz");
        let expanded = expand_source_value(&value, Some("foo"), Some("2.0"));
        assert!(expanded.contains("%{version}"), "{expanded}");
        assert!(has_unresolved_macro(&value, Some("foo"), Some("2.0")));
        assert!(source_value_matches_expanded(
            &value,
            "anything-9.9.tar.gz",
            Some("foo"),
            Some("2.0")
        ));
        // A bare macro after an inexact span nested in an
        // exact outer one stays literal too.
        let value = format!("%{{?x:%{{expand:{repeated}'}} %version ; echo '}}}}.tar.gz");
        let expanded = expand_source_value(&value, Some("foo"), Some("2.0"));
        assert!(expanded.contains("%version"), "{expanded}");
        // parse_spec collects the exact prefix and flags
        // the rest unjudged; extract_spec_version judges no
        // version past the taint.
        let text = format!(
            "Name: foo\n%{{expand:{repeated}'}} ; echo '\n}}\nVersion: 9.9\nPatch0: a.patch\n"
        );
        let info = parse_spec(&text);
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.version, None);
        assert!(info.patches.is_empty());
        assert!(info.context_inexact);
        assert_eq!(extract_spec_version(&text), None);
        let exact = parse_spec("Name: foo\nVersion: 1.0\n");
        assert!(!exact.context_inexact);
        let mut merged = exact;
        merged.merge(info);
        assert!(merged.context_inexact);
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
        // `\%` escapes the percent for both spellings, as in
        // the shared span model: literal in both matchers,
        // never expanded or wildcarded, and not unresolved.
        for (value, literal) in [
            ("\\%{name}.tar.gz", "%{name}.tar.gz"),
            ("\\%name.tar.gz", "%name.tar.gz"),
        ] {
            assert!(source_value_matches(value, literal), "{value}");
            assert!(
                source_value_matches_expanded(value, literal, name, version),
                "{value}"
            );
            assert_eq!(expand_source_value(value, name, version), literal);
            assert!(!has_unresolved_macro(value, name, version), "{value}");
        }
        // An escaped backslash leaves the percent live.
        assert_eq!(
            expand_source_value("\\\\%{name}.tar.gz", name, version),
            "\\\\foo.tar.gz"
        );
        assert_eq!(
            expand_source_value("\\\\%name.tar.gz", name, version),
            "\\\\foo.tar.gz"
        );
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
        // sanitizer cannot see the userinfo. Digit-first
        // pairs cover the escapes that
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
    fn classify_name_agrees_with_classify_over_every_table() {
        for kind in SectionKind::iter() {
            assert_eq!(SectionKind::classify_name(kind.name()), Some(kind));
            assert_eq!(SectionKind::classify(kind.as_str()), Some(kind));
            // Section names are case-insensitive in both forms.
            assert_eq!(
                SectionKind::classify_name(&kind.name().to_ascii_uppercase()),
                Some(kind)
            );
        }
        for kind in ConditionalKind::iter() {
            assert_eq!(ConditionalKind::classify_name(kind.name()), Some(kind));
            assert_eq!(ConditionalKind::classify(kind.as_str()), Some(kind));
            // Exact-case in both forms: a case variant is none.
            assert_eq!(
                ConditionalKind::classify_name(&kind.name().to_ascii_uppercase()),
                None
            );
        }
        for kind in ParserDirectiveKind::iter() {
            assert_eq!(ParserDirectiveKind::classify_name(kind.name()), Some(kind));
            assert_eq!(ParserDirectiveKind::classify(kind.as_str()), Some(kind));
            assert_eq!(
                ParserDirectiveKind::classify_name(&kind.name().to_ascii_uppercase()),
                None
            );
        }
        // The forms never accept each other's spelling, and a
        // name that merely starts with a known one is none.
        assert_eq!(SectionKind::classify_name("%package"), None);
        assert_eq!(SectionKind::classify("package"), None);
        assert_eq!(SectionKind::classify_name("preparation"), None);
        assert_eq!(ConditionalKind::classify_name("%if"), None);
        assert_eq!(ConditionalKind::classify("if"), None);
        assert_eq!(ParserDirectiveKind::classify_name("%define"), None);
        assert_eq!(ParserDirectiveKind::classify("define"), None);
        assert_eq!(ParserDirectiveKind::classify_name("definex"), None);
        assert_eq!(SectionKind::classify_name(""), None);
        // Mixed case: sections fold, conditional/parser do not.
        assert_eq!(
            SectionKind::classify_name("ChangeLog"),
            Some(SectionKind::Changelog)
        );
        assert_eq!(
            SectionKind::classify_name("Generate_BuildRequires"),
            Some(SectionKind::GenerateBuildRequires)
        );
        assert_eq!(ConditionalKind::classify_name("IfArch"), None);
        assert_eq!(ConditionalKind::classify_name("ELIFOS"), None);
        assert_eq!(ParserDirectiveKind::classify_name("Define"), None);
        assert_eq!(ParserDirectiveKind::classify_name("BCOND_WITH"), None);
        assert_eq!(ParserDirectiveKind::classify_name("bcond_With"), None);
        assert_eq!(ParserDirectiveKind::classify_name("DNL"), None);
        // Padded or suffixed names are no name either.
        assert_eq!(SectionKind::classify_name(" changelog"), None);
        assert_eq!(SectionKind::classify_name("changelog "), None);
        assert_eq!(ConditionalKind::classify_name(" ifarch"), None);
        assert_eq!(ConditionalKind::classify_name("ifarch "), None);
        assert_eq!(ConditionalKind::classify_name("ifarchx"), None);
        assert_eq!(ParserDirectiveKind::classify_name(" define"), None);
        assert_eq!(ParserDirectiveKind::classify_name("define\t"), None);
        assert_eq!(ConditionalKind::classify_name(""), None);
        assert_eq!(ParserDirectiveKind::classify_name(""), None);
    }

    #[test]
    fn whitespace_predicates_keep_their_distinct_judgements() {
        for c in [' ', '\t', '\n', '\r', '\u{c}', '\u{b}'] {
            assert!(is_rpm_whitespace(c), "{c:?}");
        }
        assert!(!is_rpm_whitespace('\u{a0}'));
        assert!(!is_rpm_whitespace('x'));
        assert!(is_separator_whitespace(' '));
        assert!(is_separator_whitespace('\t'));
        for c in ['\n', '\r', '\u{c}', '\u{b}'] {
            assert!(!is_separator_whitespace(c), "{c:?}");
        }
    }

    #[test]
    fn macro_name_grammar_is_exact() {
        for name in ["foo", "_foo", "foo1", "F_2", "_", "_9", "Z9_", "with_x"] {
            assert!(is_macro_name(name), "{name}");
        }
        for name in [
            "",
            "1foo",
            "foo-bar",
            "foo.bar",
            "foo ",
            "%foo",
            "f\u{f6}o",
            "foo:bar",
            "\u{e9}foo",
            "foo\u{e9}",
        ] {
            assert!(!is_macro_name(name), "{name}");
        }
    }

    #[test]
    fn source_patch_macro_name_registers_the_numbered_macro() {
        assert_eq!(
            source_patch_macro_name("Source").as_deref(),
            Some("SOURCE0")
        );
        assert_eq!(
            source_patch_macro_name("Source0").as_deref(),
            Some("SOURCE0")
        );
        assert_eq!(
            source_patch_macro_name("sOurCe01").as_deref(),
            Some("SOURCE1")
        );
        assert_eq!(
            source_patch_macro_name("Patch12").as_deref(),
            Some("PATCH12")
        );
        assert_eq!(
            source_patch_macro_name("Patch2147483647").as_deref(),
            Some("PATCH2147483647")
        );
        for tag in [
            "Patch2147483648",
            "Source99999999999999999999999",
            "Sourcex",
            "Source1x",
            "Sources",
            "Patchwork",
            "NoSource0",
            "Source-1",
            "",
            "Sou",
        ] {
            assert_eq!(source_patch_macro_name(tag), None, "{tag}");
        }
    }
}
