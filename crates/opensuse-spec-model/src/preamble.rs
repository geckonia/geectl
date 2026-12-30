//! The spec preamble macro model: the lines before the
//! first section header, the `%define` / `%global` /
//! `%undefine` / `%bcond` definitions and preamble tags
//! collected from them, and bounded expansion of the
//! spec's own macros over that collection.
//!
//! Expansion is fail-closed and never evaluates rpm: a
//! guarded or ambiguous definition, a macro rpm evaluates
//! (`%(...)`, `%{lua`), and an over-budget expansion stay
//! unresolvable instead of reading as a plausible value,
//! and conditions are never evaluated -- a guarded line is
//! marked and its facts refused, not branch-picked. Tag
//! values freeze where the tag stands, expanded against
//! the definitions in force there, as in RPM. Which
//! duplicate policy a reader wants, and what a frozen tag
//! value must satisfy (version charset, epoch digits,
//! package name), stays the consumer's call. The
//! single-line readers here are the collect's narrow
//! grammar (keyword boundary, first-token tag values,
//! comment stripping), not the document model's line
//! classification: the collect judges plausible preamble
//! shapes and leaves exotic ones unresolvable.

use std::collections::HashMap;
use std::ops::Range;

use crate::document::{MacroKind, macro_spans_budgeted, scan_line_openers};
use crate::spec::{
    SectionKind, consume_one_macro_number, macro_definition_argument_may_set_name,
    macro_definition_may_set_name, parse_macro_definition, parse_macro_definition_argument,
    parse_macro_undefinition,
};

/// The brace-span depth at a byte offset, read from
/// the document span model under one shared
/// quote-simulation budget: how many `%{...}` spans
/// opened before the offset still cover it. Naive
/// brace counting decrements twice for a quoted
/// closer inside an exact token (`%{?x:"}"}`), so
/// every preamble reader that judges by depth --
/// the value token, the comment strip, the emitted
/// tag scan -- reads this one model instead. A span
/// read under the exotic fallback only reads longer,
/// so its depth is a superset of the exact reading
/// and a reader judging by it fails closed, never
/// truncating at the quoted closer. The opener
/// itself stands outside its own span: a tag spelled
/// at the `%` is the construct, not text inside it,
/// while a tag after a nested token still stands
/// inside the outer span that covers it. Callers
/// walk offsets left to right.
struct BraceDepth {
    spans: Vec<Range<usize>>,
    next: usize,
    active: Vec<usize>,
}

impl BraceDepth {
    fn new(text: &str) -> Self {
        let mut budget = text.len().saturating_mul(8).saturating_add(4096);
        Self::with_budget(text, &mut budget).0
    }

    /// The depth reader over `text` under a
    /// caller-shared quote-simulation `budget`, with
    /// the quote-decision work the span scan spent
    /// for the caller to charge against its own scan
    /// budget.
    fn with_budget(text: &str, budget: &mut usize) -> (Self, usize) {
        if !text.contains("%{") {
            return (
                Self {
                    spans: Vec::new(),
                    next: 0,
                    active: Vec::new(),
                },
                0,
            );
        }
        let (spans, work) = macro_spans_budgeted(text, budget);
        let spans = spans
            .into_iter()
            .filter(|span| span.kind == MacroKind::Brace)
            .map(|span| span.span)
            .collect();
        (
            Self {
                spans,
                next: 0,
                active: Vec::new(),
            },
            work,
        )
    }

    fn depth_at(&mut self, at: usize) -> usize {
        while self.next < self.spans.len() && self.spans[self.next].start < at {
            let span = self.spans[self.next].clone();
            // A sibling that ended before this span
            // opened no longer covers anything; the
            // enclosing span, ending after it, stays.
            while self.active.last().is_some_and(|end| *end <= span.start) {
                self.active.pop();
            }
            self.active.push(span.end);
            self.next += 1;
        }
        while self.active.last().is_some_and(|end| *end <= at) {
            self.active.pop();
        }
        self.active.len()
    }
}

/// The first token of a spec tag value: whitespace ends
/// it, except inside a `%{...}` macro, whose body may
/// carry spaces (`%{defined dist}`). A `#` glued to the
/// token is part of it (`1.0#x`, a URL fragment), never a
/// comment truncation; a whitespace-separated `#`
/// comment ends the token through the whitespace. This
/// is the one token reader every spec tag value uses.
fn spec_value_token(rest: &str) -> &str {
    let rest = rest.trim_ascii_start();
    let mut depth = BraceDepth::new(rest);
    for (offset, ch) in rest.char_indices() {
        match ch {
            '#' if offset == 0 => return &rest[..offset],
            ch if ch.is_ascii_whitespace() && depth.depth_at(offset) == 0 => {
                return &rest[..offset];
            }
            _ => {}
        }
    }
    rest
}

/// Strip an ASCII prefix matched case-insensitively, without
/// lowercasing (and allocating) the whole line just to match
/// its head. The prefix is ASCII, so a head that is not on a
/// char boundary at the prefix length cannot match it.
fn strip_ascii_case_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// The rest of a keyword line (`%define`, `%bcond_with`, ...):
/// the keyword matches ASCII-casefolded at the head of the
/// trimmed line when whitespace or the end of the line follows
/// it. A bare keyword at the end of the line therefore matches
/// and yields an empty rest — the keyword is present, it just
/// carries no following name, so the name readers find none. A
/// glued spelling (`%defineversion`, `%bcond_withfoo`) is not a
/// keyword match at all: it is a macro invocation, and yields
/// `None`, as does a line that does not carry the keyword.
fn strip_spec_keyword<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let after_keyword = line.trim_ascii_start().strip_prefix(keyword)?;
    (after_keyword.is_empty() || after_keyword.starts_with(|c: char| c.is_ascii_whitespace()))
        .then_some(after_keyword)
}

/// The macro name of a keyword line: the first word after the
/// keyword, or `None` when the line does not carry the keyword
/// or carries it bare at the end of the line, with no name
/// following it (see `strip_spec_keyword`).
fn spec_keyword_name(line: &str, keyword: &str) -> Option<String> {
    strip_spec_keyword(line, keyword)?
        .split_ascii_whitespace()
        .next()
        .map(str::to_string)
}

/// The text after one tag's colon: `None` when the line
/// does not carry the tag, `Some(None)` when it carries it
/// in a shape this reader refuses to judge (exotic
/// whitespace before the colon, which rpm rejects as an
/// unknown tag -- present, never absent), and
/// `Some(Some(rest))` for the text after the colon. The
/// tag name matches ASCII-casefolded and ASCII whitespace
/// may stand before the colon (`Version : 1.0`), the same
/// rule the spec tag reader uses; junk between the name
/// and the colon (`Versions:`, `Version 1:`) is not the
/// tag.
fn tag_colon_rest<'a>(trimmed: &'a str, name: &str) -> Option<Option<&'a str>> {
    let rest = strip_ascii_case_prefix(trimmed, name)?;
    let after = rest.trim_ascii_start();
    if let Some(value) = after.strip_prefix(':') {
        return Some(Some(value));
    }
    let exotic = after.trim_start();
    (exotic.len() != after.len() && exotic.starts_with(':')).then_some(None)
}

/// One `Tag:` spec line as present or not: `None` when the
/// line does not carry the tag, `Some(None)` when the tag
/// stands present but empty (a comment-only value is empty)
/// or in a refused shape, `Some(Some(value))` for the
/// first token after the tag. The tag matches
/// ASCII-casefolded, whitespace may stand before the
/// colon, and a trailing comment is not part of the
/// value. Present-empty must stay distinguishable from
/// absent: an empty `Epoch:` is malformed, never an
/// absent epoch 0.
fn spec_tag_presence(line: &str, tag: &str) -> Option<Option<String>> {
    let trimmed = line.trim_ascii_start();
    let name = tag.strip_suffix(':').unwrap_or(tag);
    // Leading exotic whitespace is present-refused like
    // exotic whitespace before the colon, never absent.
    if trimmed.starts_with(|c: char| c.is_whitespace())
        && tag_colon_rest(trimmed.trim_start(), name).is_some()
    {
        return Some(None);
    }
    let rest = match tag_colon_rest(trimmed, name)? {
        Some(rest) => rest,
        None => return Some(None),
    };
    let value = spec_value_token(rest);
    Some((!value.is_empty()).then(|| value.to_string()))
}

/// `value` with a trailing `#` comment stripped: a `#`
/// at the start or after whitespace, outside a `%{...}`
/// macro, starts the comment. A `#` glued to the value
/// (`%define dist .fc#x`) is part of it, so the value
/// fails closed downstream instead of truncating to a
/// plausible prefix.
fn strip_spec_comment(value: &str) -> &str {
    let mut depth = BraceDepth::new(value);
    let mut previous = '\0';
    for (offset, ch) in value.char_indices() {
        if ch == '#'
            && (offset == 0 || previous.is_ascii_whitespace())
            && depth.depth_at(offset) == 0
        {
            return &value[..offset];
        }
        previous = ch;
    }
    value
}

/// One definition line: `(name, value, expand_at_definition,
/// poison)`, or `None` when the line is not a definition.
/// Exact-case like rpm (`%DEFINE` defines nothing), judged by
/// the crate's one definition grammar
/// ([`parse_macro_definition`]): `-e`/`-g` options expand at
/// definition time, a parametric definition poisons its name
/// (its body is a function, not a value), and the brace forms
/// (`%{define:name body}` / `%{global:name body}`) read
/// through the same grammar. The value is the body with a
/// trailing comment stripped, `None` when it carries none.
fn spec_macro_definition_parts(line: &str) -> Option<(String, Option<String>, bool, bool)> {
    let trimmed = line.trim_ascii_start();
    let definition = match parse_macro_definition(line) {
        Some(definition) => definition,
        None => {
            let (argument, global) = match trimmed.strip_prefix("%{define:") {
                Some(rest) => (rest, false),
                None => (trimmed.strip_prefix("%{global:")?, true),
            };
            // The brace close is the span model's, not
            // naive counting: a quoted closer inside the
            // body ends nothing early, and trailing text
            // past the real close is no plain definition,
            // so poison the name it may set. An unclosed
            // or inexact span is no exact definition
            // either; the head alone still names the
            // poison target, parametric spelling included.
            let mut budget = trimmed.len().saturating_mul(8).saturating_add(4096);
            let (spans, _work) = macro_spans_budgeted(trimmed, &mut budget);
            let outer = spans
                .into_iter()
                .find(|span| span.span.start == 0 && span.kind == MacroKind::Brace);
            let exact = outer.filter(|span| span.exact && span.closed);
            let Some(span) = exact else {
                let name = macro_definition_argument_may_set_name(argument, global)?;
                return Some((name.to_string(), None, false, true));
            };
            let inner = &argument[..span.span.end - 1 - (trimmed.len() - argument.len())];
            let trailing = &trimmed[span.span.end..];
            if !strip_spec_comment(trailing).trim_ascii().is_empty() {
                let name = macro_definition_argument_may_set_name(inner, global)?;
                return Some((name.to_string(), None, false, true));
            }
            match parse_macro_definition_argument(inner, global) {
                Some(definition) => definition,
                None => {
                    let name = macro_definition_argument_may_set_name(inner, global)?;
                    return Some((name.to_string(), None, false, true));
                }
            }
        }
    };
    let value = strip_spec_comment(definition.body).trim_ascii();
    Some((
        definition.name.to_string(),
        (!value.is_empty()).then(|| value.to_string()),
        definition.expand_at_definition,
        definition.options.is_some(),
    ))
}

/// The macro name of one `%undefine` line, or `None` when the
/// line is not an undefinition. The keyword boundary is the
/// definition reader's: a bare `%undefine` matches but names
/// nothing, a glued `%undefineversion` does not match.
fn spec_macro_undefinition(line: &str) -> Option<String> {
    parse_macro_undefinition(line).map(str::to_string)
}

/// A spec section header line (`%description`, `%changelog`,
/// ...): `Some(true)` for `%changelog`, `Some(false)` for any
/// other section, `None` when the line is not a section
/// header. The classification is the crate's one section
/// table ([`SectionKind::classify`], case-insensitive like
/// rpm), so the preamble stops at every section the model
/// knows -- `%conf`, `%sepolicy`, `%end` included -- and
/// never keeps a second section list beside it. Stopping
/// earlier only refuses preamble facts, never invents them.
fn spec_section_header(content: &str) -> Option<bool> {
    let trimmed = content.trim_ascii();
    if !trimmed.starts_with('%') || trimmed.starts_with("%{") {
        return None;
    }
    let name = trimmed[1..].split_ascii_whitespace().next().unwrap_or("");
    SectionKind::classify_name(name).map(|kind| kind == SectionKind::Changelog)
}

/// True for a conditional-opening directive: `%if` /
/// `%ifarch` / `%ifnarch` / `%ifos` / `%ifnos`, spaced or
/// with the expression glued to the keyword
/// (`%if0%{?fedora}`, `%if(%{defined foo})`). A glued
/// spelling is the keyword when what follows starts an
/// expression -- a digit (`%if0%{?fedora}`), `(`, `%`, an
/// operator -- while a letter or `_` makes a longer macro
/// invocation (`%iffoo`), never a guard. `%else` /
/// `%elif` (glued or spaced) open nothing: the branch stays at the depth
/// the `%if` opened, so they need no handling here.
fn spec_if_directive(directive: &str) -> bool {
    // Longest keyword first: `%ifarch%{?unknown}` is the
    // arch guard with the expression glued to it, not the
    // `%if` keyword followed by a longer macro name.
    for candidate in ["%ifnarch", "%ifarch", "%ifnos", "%ifos", "%if"] {
        if let Some(rest) = strip_ascii_case_prefix(directive, candidate) {
            return rest.is_empty()
                || rest
                    .chars()
                    .next()
                    .is_some_and(|ch| !ch.is_ascii_alphabetic() && ch != '_');
        }
    }
    false
}

/// True when `line` ends in an odd run of backslashes, so
/// the next physical line continues it.
fn line_continues(line: &str) -> bool {
    (line.len() - line.trim_end_matches('\\').len()) % 2 == 1
}

/// True for a consuming `%dnl` on `line`: reached indented
/// or mid-text, it swallows its one backslash continuation
/// line. A column-0 `%dnl` consumes nothing. A `%dnl`
/// glued to a preceding construct consumes only when that
/// construct expands to text, which this reader does not
/// judge, so it counts as consuming here and the
/// continuation line's facts are refused either way.
fn consuming_dnl(line: &str) -> bool {
    if strip_ascii_case_prefix(line, "%dnl")
        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    {
        // Column-0: the rest of the line is discard text,
        // a `%dnl` spelled in it decides nothing.
        return false;
    }
    let bytes = line.as_bytes();
    bytes.windows(4).enumerate().any(|(at, window)| {
        at > 0
            && window.eq_ignore_ascii_case(b"%dnl")
            && bytes
                .get(at + 4)
                .is_none_or(|next| !next.is_ascii_alphanumeric() && *next != b'_')
    })
}

/// True when `line` opens a definition whose backslash
/// continuation lines are its body: a plain definition at
/// the line head, a brace definition spelled anywhere on
/// the line, or the document model's first top-level
/// opener standing as a definition -- a commented or
/// embedded `%define` consumes its continuation exactly
/// as a column-0 one does, so the tag spelled there is
/// body text. A `%dnl` opener reached first discards the
/// rest of the line, definition spellings included, and
/// decides the line instead.
fn definition_opens_continuation(line: &str) -> bool {
    if spec_macro_definition_parts(line).is_some() {
        return true;
    }
    let openers = scan_line_openers(line);
    if let Some(first) = openers.first()
        && first.definition
    {
        return true;
    }
    // A brace directive spelled before any `%dnl` opener
    // consumes its continuation; one in the discarded
    // text after it, or escaped, opens nothing.
    let dnl_at = openers.first().map(|opener| opener.at);
    // Every match stands for judgement, not the first
    // per keyword: an escaped first spelling
    // (`\%{define:foo}`) hides no second opener.
    ["%{define:", "%{global:", "%{undefine:", "%{bcond"]
        .iter()
        .any(|keyword| {
            line.match_indices(keyword).any(|(at, _)| {
                dnl_at.is_none_or(|dnl_at| at < dnl_at)
                    && (at - line[..at].trim_end_matches('\\').len()).is_multiple_of(2)
            })
        })
}

/// The spec preamble: every line before the first section
/// header, each paired with whether an `%if` guard covers it.
/// Defines and tags in a section body (`%build`, `%description`,
/// a subpackage's `%package` preamble, the `%changelog`) are
/// not preamble facts and never reach the readers; a guarded
/// line is marked so the readers can refuse to trust it
/// instead of evaluating the condition. The backslash
/// continuation lines of a definition (its body, chaining)
/// and the one line a consuming `%dnl` swallows are marked
/// guarded the same way: a tag spelled there is body or
/// comment text, never a preamble fact.
pub fn spec_preamble_lines(spec_text: &str) -> Vec<(&str, bool)> {
    let mut lines = Vec::new();
    let mut depth = 0usize;
    // The continuation the next line stands in, when one is
    // open: `Some(true)` a definition body, which chains
    // while each line ends in an odd backslash run;
    // `Some(false)` the one line a consuming `%dnl`
    // swallows, which never chains.
    let mut continuation: Option<bool> = None;
    for line in spec_text.lines() {
        if continuation.is_none() && spec_section_header(line).is_some() {
            break;
        }
        lines.push((line, depth > 0 || continuation.is_some()));
        if let Some(definition) = continuation {
            continuation = (definition && line_continues(line)).then_some(true);
            continue;
        }
        let directive = line.split_ascii_whitespace().next().unwrap_or("");
        if spec_if_directive(directive) {
            depth += 1;
        } else if line
            .trim_ascii()
            .strip_prefix("%endif")
            .is_some_and(|rest| {
                rest.trim_ascii().is_empty()
                    || rest.starts_with('#')
                    || rest.starts_with(|c: char| c.is_ascii_whitespace())
                        && rest.trim_ascii_start().starts_with('#')
            })
        {
            // Only the exact lowercase closer closes, with
            // nothing but a comment after it: an opener may
            // mark conservatively, but a case-insensitive
            // or junk-carrying closer would drop the depth
            // inside an inactive branch and expose its
            // facts as definite.
            depth = depth.saturating_sub(1);
        }
        if line_continues(line) {
            if definition_opens_continuation(line) {
                continuation = Some(true);
            } else if consuming_dnl(line) {
                continuation = Some(false);
            }
        }
    }
    lines
}

/// How the collect resolves a macro defined more
/// than once without a guard: a version reader takes the
/// last definition, as RPM does; a source reader treats
/// differing duplicates as ambiguous, so a source built
/// from either reading stays macro-tainted instead of
/// picking one. The policy also states the reader, which
/// is why it controls version preservation in expansion:
/// the ambiguous policy leaves `%{version}` as written,
/// since a source reader reads the tag scheme from the
/// literal reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroDuplicatePolicy {
    LastWins,
    Ambiguous,
}

impl MacroDuplicatePolicy {
    /// Whether expansion leaves `%{version}` as written. A
    /// source reader (`Ambiguous`) reads the tag scheme
    /// from the literal reference, so expanding it would
    /// erase the scheme it classifies by; a version reader
    /// (`LastWins`) expands it like any other macro, since
    /// the version value is what it is reading.
    fn preserve_version(self) -> bool {
        matches!(self, MacroDuplicatePolicy::Ambiguous)
    }
}

/// One `%bcond_with` / `%bcond_without` line: `(name, with)`,
/// or `None` when the line is neither. The keyword boundary is
/// the definition reader's: a bare `%bcond_with` matches but
/// names nothing, a glued `%bcond_withfoo` does not match.
fn spec_bcond(line: &str) -> Option<(String, bool)> {
    // `%bcond_without` first: it carries `%bcond_with` as a
    // prefix.
    if let Some(name) = spec_keyword_name(line, "%bcond_without") {
        return Some((name, false));
    }
    spec_keyword_name(line, "%bcond_with").map(|name| (name, true))
}

/// One `%bcond_override_default` line's macro name, or
/// `None` when the line is not one. Same keyword boundary as
/// the other readers: bare matches with no name, glued does
/// not match.
fn spec_bcond_override(line: &str) -> Option<String> {
    spec_keyword_name(line, "%bcond_override_default")
}

/// One preamble tag line as the collect and the frozen
/// lookup read it: a seed for its normalized macro key,
/// or a macro-numbered `Source%{n}:` / `Patch%{n}:` whose
/// number this reader cannot judge, so it may duplicate
/// any numbered slot of its family.
enum TagSeed {
    Seed(String, Option<String>),
    MacroNumbered(&'static str),
    /// A macro in or before a plain tag name
    /// (`Version%{?x}:`, `%{?x}Version:`) that may spell
    /// this normalized key's tag.
    MacroNamed(String),
}

/// The end of one macro token at the head of `rest`
/// (`%{...}`, `%(...)`, `%[...]`, `%?name`, `%!?name`,
/// `%?!name`, `%!name`, `%name`), or the bytes the
/// failed token scan read when no token stands there.
/// This is the fallback beside the span reader in
/// [`after_macro_tokens`]: an exact closed brace or
/// paren token is consumed there under the shared
/// quote budget, quoted closers included, so the
/// plain depth counting here only ever reads the
/// forms that reader refuses -- the expression form,
/// whose bracket counting is rpm's own, and an
/// inexact or unclosed brace or paren token, whose
/// fallback end only ever adds a poison when a tag
/// colon follows it. An unclosed token ends nowhere
/// judgable and its closer search read the whole
/// remaining suffix, while a failed bare token read
/// only its marker.
fn macro_token_end(rest: &str) -> Result<usize, usize> {
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'%') {
        return Err(0);
    }
    match bytes.get(1) {
        Some(b'{') => scan_brace_close(bytes, 2, 1)
            .map(|close| close + 1)
            .ok_or(rest.len()),
        Some(b'(') | Some(b'[') => {
            let (open, close) = if bytes[1] == b'(' {
                (b'(', b')')
            } else {
                (b'[', b']')
            };
            let mut depth = 0usize;
            for (at, byte) in bytes.iter().enumerate().skip(1) {
                match *byte {
                    byte if byte == open => depth += 1,
                    byte if byte == close => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(at + 1);
                        }
                    }
                    _ => {}
                }
            }
            Err(rest.len())
        }
        _ => {
            // The negated conditional marker reads in
            // either order (`%!?name`, `%?!name`), as the
            // document model reads it.
            let mut at = 1;
            if rest[at..].starts_with("!?") || rest[at..].starts_with("?!") {
                at += 2;
            } else if matches!(bytes.get(at), Some(b'!') | Some(b'?')) {
                at += 1;
            }
            let name_start = at;
            while bytes
                .get(at)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                at += 1;
            }
            if at > name_start { Ok(at) } else { Err(at) }
        }
    }
}

/// The text after a chain of macro tokens at the head
/// of `rest`, or `None` when no token stands there,
/// with the bytes the scan read. Each token is read
/// once, by the macro-number reader where it consumes
/// the token and by the token reader for the forms it
/// refuses (`%[..]`, an inexact span's brace end),
/// under one quote-simulation budget shared over the
/// chain: retrying a whole-chain consumer per token
/// instead rescans the chain quadratically when a
/// later token fails it, and a fresh simulation budget
/// per token rescans the quote-bearing suffix per
/// quoted closer. The scan charge a budgeting caller
/// reads is the work actually done -- the token bytes
/// plus the quote-decision work beside them, a cheap
/// failed token charging its marker alone -- so an
/// overlapping spelling whose simulation read the
/// suffix charges the suffix, not the token it
/// returned.
fn after_macro_tokens(mut rest: &str) -> (Option<&str>, usize) {
    let mut consumed = false;
    let mut scanned = 0usize;
    let mut budget = rest.len().saturating_mul(8).saturating_add(4096);
    while rest.starts_with('%') {
        let (number, work) = consume_one_macro_number(rest, &mut budget);
        scanned = scanned.saturating_add(work);
        let after = match number {
            Ok(after) => {
                scanned = scanned.saturating_add(rest.len() - after.len());
                after
            }
            Err(number_scan) => match macro_token_end(rest) {
                Ok(end) => {
                    scanned = scanned.saturating_add(number_scan).saturating_add(end);
                    &rest[end..]
                }
                Err(token_scan) => {
                    return (
                        None,
                        scanned
                            .saturating_add(number_scan)
                            .saturating_add(token_scan),
                    );
                }
            },
        };
        if after.len() == rest.len() {
            break;
        }
        consumed = true;
        rest = after;
    }
    (consumed.then_some(rest), scanned)
}

/// True when `rest` stands as a tag colon: ASCII
/// whitespace then `:`, or exotic whitespace then `:`
/// (present-refused, counted the same).
fn tag_colon_follows(rest: &str) -> bool {
    let after = rest.trim_ascii_start();
    after.starts_with(':')
        || (after.trim_start().len() != after.len() && after.trim_start().starts_with(':'))
}

/// The literal tag name a macro-split spelling may spell
/// (`Ver%{?x}sion:` -> `Version`), or `None` when the
/// line is not a macro-carrying tag shape: literal
/// alphanumerics and macro tokens up to the tag colon,
/// with at least one macro among them. The second value
/// is the bytes the scan read, so a caller scanning many
/// overlapping spellings on one line can budget the work
/// instead of rescanning the suffix per spelling: a
/// failed macro token charges the bytes its own scan
/// read, the whole remaining suffix only when its
/// closer search read it.
fn macro_split_tag_literal(trimmed: &str) -> (Option<String>, usize) {
    let start_len = trimmed.len();
    let mut literal = String::new();
    let mut saw_macro = false;
    // Scan work past the bytes consumed: a token read by
    // both the span reader and the token reader charges
    // both reads, not the token length alone.
    let mut extra_scan = 0usize;
    let mut rest = trimmed;
    loop {
        if rest.starts_with(':') {
            let scanned = start_len - rest.len() + extra_scan;
            return (
                (saw_macro && !literal.is_empty()).then_some(literal),
                scanned,
            );
        }
        if rest.starts_with('%') {
            let (after, scan) = after_macro_tokens(rest);
            let Some(after) = after else {
                return (None, start_len - rest.len() + extra_scan + scan);
            };
            extra_scan += scan - (rest.len() - after.len());
            rest = after;
            saw_macro = true;
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            return (None, start_len + extra_scan);
        };
        if ch.is_ascii_alphanumeric() {
            literal.push(ch);
            rest = &rest[ch.len_utf8()..];
        } else if ch.is_whitespace() {
            let trimmed = rest.trim_start();
            if tag_colon_follows(rest) {
                let scanned = start_len - trimmed.len() + extra_scan;
                return (
                    (saw_macro && !literal.is_empty()).then_some(literal),
                    scanned,
                );
            }
            // Whitespace before a macro suffix
            // (`Version %{?y}:`) still spells the tag.
            if trimmed.starts_with('%')
                || (saw_macro
                    && trimmed
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric()))
            {
                rest = trimmed;
            } else {
                return (None, start_len - trimmed.len() + extra_scan);
            }
        } else {
            return (None, start_len - rest.len() + extra_scan + ch.len_utf8());
        }
    }
}

/// The plain (unnumbered) seed tags, by normalized key:
/// the one list the macro-named, emitted, embedded, and
/// frozen readers share.
const PLAIN_TAG_KEYS: [&str; 12] = [
    "summary",
    "license",
    "group",
    "vendor",
    "distribution",
    "packager",
    "name",
    "version",
    "release",
    "url",
    "buildarch",
    "epoch",
];

/// A macro in or before a seedable tag name, as the
/// normalized key it may duplicate, or `None` when the
/// line carries no such shape.
fn macro_named_tag(trimmed: &str) -> Option<TagSeed> {
    for tag in PLAIN_TAG_KEYS {
        if let Some(rest) = strip_ascii_case_prefix(trimmed, tag)
            && rest.starts_with('%')
            && after_macro_tokens(rest).0.is_some_and(tag_colon_follows)
        {
            return Some(TagSeed::MacroNamed(tag.to_string()));
        }
    }
    // A macro splitting the name or digits themselves
    // (`Ver%{?x}sion:`, `Source%{?x}0:`): the literal
    // concatenation may spell the tag.
    if let Some(literal) = macro_split_tag_literal(trimmed).0 {
        for tag in PLAIN_TAG_KEYS {
            if literal.eq_ignore_ascii_case(tag) {
                return Some(TagSeed::MacroNamed(tag.to_string()));
            }
        }
        if let Some(prefix) = family_of_literal(&literal) {
            return Some(TagSeed::MacroNumbered(prefix));
        }
    }
    if trimmed.starts_with('%')
        && let (Some(rest), _) = after_macro_tokens(trimmed)
    {
        for tag in PLAIN_TAG_KEYS {
            if tag_colon_rest(rest, tag).is_some() {
                return Some(TagSeed::MacroNamed(tag.to_string()));
            }
        }
        for (prefix, macro_prefix) in [("source", "SOURCE"), ("patch", "PATCH")] {
            if let Some(after) = strip_ascii_case_prefix(rest, prefix) {
                let digits =
                    after.len() - after.trim_start_matches(|c: char| c.is_ascii_digit()).len();
                if tag_colon_follows(&after[digits..]) {
                    let number = after[..digits].trim_start_matches('0');
                    let number = if number.is_empty() { "0" } else { number };
                    return Some(TagSeed::MacroNamed(format!("{macro_prefix}{number}")));
                }
                if after[digits..].starts_with('%')
                    && after_macro_tokens(&after[digits..])
                        .0
                        .is_some_and(tag_colon_follows)
                {
                    return Some(TagSeed::MacroNumbered(macro_prefix));
                }
            }
        }
    }
    None
}

/// The macro a preamble tag line defines, with its value:
/// the preamble tags define their macros (`%name`,
/// `%version`, `%epoch`, `%summary`, `%SOURCE0`, ...) where
/// they stand. The value is the first token, except the
/// whole-line tags (`Summary:`, `License:`, `Group:`,
/// `Vendor:`, `Distribution:`, `Packager:`), whose macro
/// is the whole line. Numbered `Source<n>:` / `Patch<n>:`
/// tags seed `SOURCE<n>` / `PATCH<n>` under the normalized
/// number (bare and zero-padded spellings are number 0),
/// whitespace may stand before the colon, and a
/// macro-numbered spelling seeds nothing definite. The
/// value is `None` for a tag standing empty or in a
/// refused shape, so the tag still takes its slot instead
/// of a later duplicate silently winning. This is the one
/// reader the seed collect and the frozen occurrence
/// count share, so a tag one of them sees is a tag both
/// see under the same key.
fn spec_tag_seed(line: &str) -> Option<TagSeed> {
    let trimmed = line.trim_ascii_start();
    // Leading exotic whitespace: the tag stands
    // present-refused, never absent.
    if trimmed.starts_with(|c: char| c.is_whitespace()) {
        return match spec_tag_seed(trimmed.trim_start()) {
            Some(TagSeed::Seed(key, _)) => Some(TagSeed::Seed(key, None)),
            other => other,
        };
    }
    for (tag, macro_name) in [
        ("summary", "summary"),
        ("license", "license"),
        ("group", "group"),
        ("vendor", "vendor"),
        ("distribution", "distribution"),
        ("packager", "packager"),
    ] {
        match tag_colon_rest(trimmed, tag) {
            Some(Some(rest)) => {
                let value = strip_spec_comment(rest).trim_ascii();
                return Some(TagSeed::Seed(
                    macro_name.to_string(),
                    (!value.is_empty()).then(|| value.to_string()),
                ));
            }
            Some(None) => return Some(TagSeed::Seed(macro_name.to_string(), None)),
            None => {}
        }
    }
    for (tag, macro_name) in [
        ("name", "name"),
        ("version", "version"),
        ("release", "release"),
        ("url", "url"),
        ("buildarch", "buildarch"),
        ("epoch", "epoch"),
    ] {
        match tag_colon_rest(trimmed, tag) {
            Some(Some(rest)) => {
                let value = spec_value_token(rest);
                return Some(TagSeed::Seed(
                    macro_name.to_string(),
                    (!value.is_empty()).then(|| value.to_string()),
                ));
            }
            Some(None) => return Some(TagSeed::Seed(macro_name.to_string(), None)),
            None => {}
        }
    }
    for (prefix, macro_prefix) in [("source", "SOURCE"), ("patch", "PATCH")] {
        let Some(rest) = strip_ascii_case_prefix(trimmed, prefix) else {
            continue;
        };
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let after = &rest[digits..];
        // A macro number attaches to the tag or its digits
        // (`Source%{n}:`, `Patch1%n:`): the number is
        // unjudgeable, never invisible.
        let after = if after.starts_with('%') {
            match after_macro_tokens(after).0 {
                Some(after) if tag_colon_follows(after) => {
                    return Some(TagSeed::MacroNumbered(macro_prefix));
                }
                _ => continue,
            }
        } else {
            after
        };
        let number = rest[..digits].trim_start_matches('0');
        let number = if number.is_empty() { "0" } else { number };
        let key = format!("{macro_prefix}{number}");
        let trimmed_after = after.trim_ascii_start();
        if let Some(value_rest) = trimmed_after.strip_prefix(':') {
            let value = spec_value_token(value_rest);
            return Some(TagSeed::Seed(
                key,
                (!value.is_empty()).then(|| value.to_string()),
            ));
        }
        let exotic = trimmed_after.trim_start();
        if exotic.len() != trimmed_after.len() && exotic.starts_with(':') {
            return Some(TagSeed::Seed(key, None));
        }
    }
    macro_named_tag(trimmed)
}

/// The seed a preamble tag line defines, or `None` when
/// the line is not a seedable tag (a macro-numbered
/// spelling seeds nothing definite).
#[cfg(test)]
fn spec_tag_macro(line: &str) -> Option<(String, Option<String>)> {
    match spec_tag_seed(line) {
        Some(TagSeed::Seed(key, value)) => Some((key, value)),
        _ => None,
    }
}

/// The numbered family a normalized seed key belongs to
/// (`SOURCE0` -> `SOURCE`), or `None` for a plain tag.
fn numbered_family(key: &str) -> Option<&'static str> {
    ["SOURCE", "PATCH"].into_iter().find(|prefix| {
        key.strip_prefix(prefix)
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// How one macro stands while the preamble is collected.
#[derive(Clone, PartialEq)]
enum CollectState {
    Value(String),
    // Guarded: the value in force depends on a condition
    // this reader does not evaluate.
    Guarded,
    // Defined twice with different text under the
    // ambiguous-duplicates policy.
    Ambiguous,
}

/// True for a tag seed value RPM would accept for that
/// tag: an epoch is digits, a version/release carries
/// only alphanumerics and `. _ + ~ ^`. A seed outside
/// that (`Epoch: 1:2`, `Release: 1-2`) is unresolvable
/// instead of a macro expanding into other slots as a
/// plausible value RPM would reject.
fn valid_tag_seed(macro_name: &str, value: &str) -> bool {
    match macro_name {
        "epoch" => !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()),
        "version" | "release" => {
            !value.is_empty()
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '^'))
        }
        _ => true,
    }
}

/// The collect-wide expansion budget: work and retained
/// snapshot/seed bytes spent so far in one
/// collect pass.
#[derive(Default)]
struct CollectBudget {
    expansions: usize,
    retained_bytes: usize,
}

/// The most macro expansions one collect spends across
/// every `%global` snapshot and tag seed together.
const MAX_COLLECT_MACRO_EXPANSIONS: usize = MAX_MACRO_EXPANSIONS;

/// The most expanded bytes one collect retains across
/// every snapshot and seed together: a few large
/// snapshots fit, a preamble of them does not.
const MAX_COLLECT_RETAINED_BYTES: usize = 4 * MAX_EXPANDED_SPEC_VALUE_BYTES;

/// The tag literals a brace construct on `line` may emit
/// (`%{?x:Version: 9}`, `%{expand:Source0: b}`): a tag
/// spelling standing inside a `%{...}` body at a body
/// boundary. Conditional tag emission is a spec idiom, so
/// the emitted tag counts as an occurrence of its slot
/// instead of leaving the first tag definite.
enum EmittedTag {
    Literal(String),
    Family(&'static str),
    /// The scan work budget ran out: the line may emit
    /// any tag, so every slot poisons instead of the
    /// unscanned spellings reading as absent.
    All,
}

/// The numbered family a macro-carrying tag spelling may
/// land in: any literal concatenation spelling Source or
/// Patch plus digits, however the macros decorate it
/// (`Source%{n}1:`, `Sour%{?y}ce%{n}:`), poisons the
/// whole family. The exact slot is unknowable without
/// evaluating the macros, so the boundary is family-wide
/// fail-closed rather than a definite exact slot.
fn family_of_literal(literal: &str) -> Option<&'static str> {
    for (tag, prefix) in [("source", "SOURCE"), ("patch", "PATCH")] {
        if let Some(digits) = strip_ascii_case_prefix(literal, tag)
            && digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Some(prefix);
        }
    }
    None
}

/// The scan-work budget for one line: linear in its
/// length, so overlapping suffix scans past it poison
/// every slot instead of running quadratically.
fn scan_work_budget(line: &str) -> usize {
    line.len().saturating_mul(8).saturating_add(1024)
}

fn emitted_tags(line: &str) -> Vec<EmittedTag> {
    let bytes = line.as_bytes();
    let mut literals = Vec::new();
    let mut at = 0;
    // Depth is the span model's, under one shared
    // quote-simulation budget: naive brace counting
    // decrements twice for a quoted closer inside an
    // exact nested token (`%{?z:%{?x:"}"}Version: 9}`),
    // dropping the tag after the token to depth zero
    // and reading the first tag definite. The span
    // scan's quote-decision work charges the scan
    // budget below, so a quote-bearing line cannot
    // spend the simulation for free beside the
    // spelling scans.
    let mut quote_budget = line.len().saturating_mul(8).saturating_add(4096);
    let (mut depth, sim_work) = BraceDepth::with_budget(line, &mut quote_budget);
    // Overlapping spellings each scan the remaining
    // suffix (`%{?x:a%{?y}a%{?y}...}` with no colon), so
    // the scan work is budgeted against the line length:
    // past the budget the line poisons every slot
    // ([`EmittedTag::All`]) instead of the quadratic
    // scan running or the unscanned spellings reading
    // absent. Each scan charges the bytes it actually
    // read -- a failed token its marker alone, an
    // unclosed token the suffix its closer search read
    // -- so one scan past the budget is bounded by its
    // own charge and the total stays linear.
    let budget = scan_work_budget(line);
    let mut scanned = sim_work;
    if scanned > budget {
        literals.push(EmittedTag::All);
        return literals;
    }
    while at < bytes.len() {
        // A tag spelling at a brace-body boundary, literal
        // or macro-carrying (`Ver%{?y}sion:`,
        // `%{?y}Version:`, `Source%{n}:`): the same
        // macro-name machinery as a line-head tag.
        let boundary = at == 0
            || line.is_char_boundary(at)
                && line[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|ch| matches!(ch, ':' | '{' | '}') || ch.is_whitespace());
        // A brace opener itself is the construct, not a
        // tag spelling inside it: the tag after its
        // token stands at its own boundary, and scanning
        // from every nested opener would charge the
        // unclosed suffix per opener on a line of
        // repeated definitions.
        if boundary
            && (bytes[at].is_ascii_alphabetic()
                || bytes[at] == b'%' && bytes.get(at + 1) != Some(&b'{'))
            && depth.depth_at(at) > 0
        {
            let rest = &line[at..];
            // One scan, reused for the family and literal
            // readings alike.
            let (literal, scan) = macro_split_tag_literal(rest);
            scanned = scanned.saturating_add(scan);
            if scanned > budget {
                literals.push(EmittedTag::All);
                return literals;
            }
            if let Some(literal) = literal {
                if let Some(prefix) = family_of_literal(&literal) {
                    literals.push(EmittedTag::Family(prefix));
                } else {
                    literals.push(EmittedTag::Literal(literal));
                }
            } else if bytes[at].is_ascii_alphabetic() {
                let name_len = rest
                    .bytes()
                    .take_while(|byte| byte.is_ascii_alphanumeric())
                    .count();
                let after_name = &rest[name_len..];
                scanned = scanned
                    .saturating_add(name_len + (after_name.len() - after_name.trim_start().len()));
                if scanned > budget {
                    literals.push(EmittedTag::All);
                    return literals;
                }
                if tag_colon_follows(after_name) {
                    literals.push(EmittedTag::Literal(rest[..name_len].to_string()));
                }
            }
        }
        at += 1;
    }
    literals
}

/// The normalized seed keys `line` may emit from a brace
/// construct, for the collect's slot poisoning.
fn emitted_tag_keys(line: &str) -> (Vec<String>, Vec<&'static str>) {
    let mut keys = Vec::new();
    let mut families = Vec::new();
    for emitted in emitted_tags(line) {
        let literal = match emitted {
            EmittedTag::Family(prefix) => {
                families.push(prefix);
                continue;
            }
            EmittedTag::All => {
                families.extend(["SOURCE", "PATCH"]);
                keys.extend(PLAIN_TAG_KEYS.map(str::to_string));
                continue;
            }
            EmittedTag::Literal(literal) => literal,
        };
        let key = frozen_tag_key(&literal);
        if numbered_family(&key).is_some() || PLAIN_TAG_KEYS.contains(&key.as_str()) {
            keys.push(key);
        }
    }
    (keys, families)
}

/// One embedded directive's poison target: a macro an
/// embedded definition or undefinition may have set, or a
/// bcond name whose `with_<name>` it may have flipped.
enum EmbeddedPoison {
    Macro(String),
    Bcond(String),
}

/// The name an embedded definition may set, or `None`
/// when the spelling is no definition. The poison needs
/// the name alone, so neither the parametric option
/// list nor the body is ever read: reading either per
/// embedded spelling rescans the remaining suffix per
/// opener on a line of repeated definitions, to a
/// distant closing paren or the line end. An unclosed
/// parametric spelling still names its target, so the
/// poison is a superset of the exact definition
/// reading and no spelling is abandoned unscanned.
fn embedded_definition_name(line: &str) -> Option<String> {
    if let Some(name) = macro_definition_may_set_name(line) {
        return Some(name.to_string());
    }
    let trimmed = line.trim_ascii_start();
    let (argument, global) = match trimmed.strip_prefix("%{define:") {
        Some(rest) => (rest, false),
        None => (trimmed.strip_prefix("%{global:")?, true),
    };
    macro_definition_argument_may_set_name(argument, global).map(str::to_string)
}

/// The directives spelled anywhere but the line head --
/// commented, embedded in a tag value, after a conditional
/// directive -- whose targets must not read definite. RPM
/// expands macros in comments and mid-line, so a commented
/// `%define` redefines, a commented `%undefine` removes,
/// and a commented `%bcond_without` flips, exactly as the
/// column-0 forms do; this reader does not model the
/// value, so the target is unresolved instead of the
/// stale definite reading. A `%dnl` reached first
/// discards the rest of the line, directives included.
/// The head directive itself is the collect's normal
/// branch and is not reported here.
fn embedded_directive_poisons(line: &str) -> Vec<EmbeddedPoison> {
    let head = line.len() - line.trim_ascii_start().len();
    let openers = scan_line_openers(line);
    let cutoff = openers
        .first()
        .filter(|opener| !opener.definition)
        .map(|opener| opener.at);
    let live = |at: usize| cutoff.is_none_or(|cutoff| at < cutoff);
    let mut poisons = Vec::new();
    // Every spelling is judged by its head alone --
    // keyword, options, name -- so the scan is linear
    // in the line however many directives it carries,
    // and no budget ever abandons the later spellings
    // unscanned: a target spelled after a long chain
    // of parametric definitions poisons exactly as one
    // spelled alone does, known key or not.
    for opener in &openers {
        if opener.definition
            && opener.at > head
            && live(opener.at)
            && let Some(name) = embedded_definition_name(&line[opener.at..])
        {
            poisons.push(EmbeddedPoison::Macro(name));
        }
    }
    // Brace parametric directives execute wherever they
    // stand. The define forms at the head are the collect's
    // normal branch; the undefine and bcond forms have no
    // head branch, so they poison at the head too.
    for keyword in [
        "%{define:",
        "%{global:",
        "%{undefine:",
        "%{bcond_override_default:",
        "%{bcond_without:",
        "%{bcond_with:",
        "%{bcond:",
    ] {
        for (at, _) in line.match_indices(keyword) {
            let define = matches!(keyword, "%{define:" | "%{global:");
            if (define && at <= head) || !live(at) {
                continue;
            }
            if define {
                if let Some(name) = embedded_definition_name(&line[at..]) {
                    poisons.push(EmbeddedPoison::Macro(name));
                }
                continue;
            }
            let rest = &line[at + keyword.len()..];
            // The bcond name may stand after whitespace;
            // the undefine form may not.
            let rest = if keyword == "%{undefine:" {
                rest
            } else {
                rest.trim_ascii_start()
            };
            let name_len = rest
                .bytes()
                .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                .count();
            if name_len == 0 {
                continue;
            }
            let name = rest[..name_len].to_string();
            if keyword == "%{undefine:" {
                poisons.push(EmbeddedPoison::Macro(name));
            } else {
                poisons.push(EmbeddedPoison::Bcond(name));
            }
        }
    }
    for keyword in [
        "%bcond_override_default",
        "%bcond_without",
        "%bcond_with",
        "%undefine",
        "%define",
        "%global",
        "%bcond",
    ] {
        for (at, _) in line.match_indices(keyword) {
            if at <= head || !live(at) {
                continue;
            }
            // A glued spelling is a longer macro invocation,
            // never the directive; an escaped spelling
            // still executes in comments and tag values.
            let before = &line[..at];
            if before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            if matches!(keyword, "%define" | "%global") {
                if let Some(name) = embedded_definition_name(&line[at..]) {
                    poisons.push(EmbeddedPoison::Macro(name));
                }
                continue;
            }
            // The name is the alphanumeric run after the
            // keyword and its whitespace: a trailing `}`
            // from the enclosing form glues to the token
            // (`%{expand:%undefine version}`) and must not
            // hide the target. No whitespace means a glued
            // longer invocation, never the directive.
            let rest = &line[at + keyword.len()..];
            if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                continue;
            }
            let rest = rest.trim_ascii_start();
            let name_len = rest
                .bytes()
                .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                .count();
            if name_len == 0 {
                continue;
            }
            let name = rest[..name_len].to_string();
            if keyword == "%undefine" {
                poisons.push(EmbeddedPoison::Macro(name));
            } else {
                poisons.push(EmbeddedPoison::Bcond(name));
            }
        }
    }
    poisons
}

/// Collect the preamble's `%define` / `%global` definitions
/// into the map the expander reads. An empty
/// definition defines the macro as empty, clearing any
/// earlier value; `%undefine` removes it. A guarded
/// definition or undefinition makes the macro unresolvable
/// (`None` in the map, so uses stay literal) unless it
/// restates the literal value already in force: the
/// condition is not evaluated, so neither branch of an
/// `%if`/`%else` pair can be trusted, while an unguarded
/// definition after the guard overwrites either branch and
/// resolves again. The preamble tags seed their macros in
/// order, and `%bcond_with` / `%bcond_without` follow RPM's
/// `with_<name>` model.
/// The collected definitions plus the frozen tag values:
/// the first unguarded tag's expanded value per tag macro,
/// removed when a guarded tag conflicts with it. The tag
/// value stays the tag's even when a later `%define`
/// overrides the macro.
pub fn collect_spec_macros_and_tags(
    lines: &[(&str, bool)],
    policy: MacroDuplicatePolicy,
) -> (HashMap<String, Option<String>>, HashMap<String, String>) {
    type State = CollectState;
    // The expansion map, kept in step with `defs` on every
    // mutation so a `%global` snapshot borrows it instead of
    // cloning every definition per global.
    fn sync(snapshot: &mut HashMap<String, Option<String>>, key: &str, state: Option<&State>) {
        match state {
            Some(State::Value(value)) => {
                snapshot.insert(key.to_string(), Some(value.clone()));
            }
            Some(State::Guarded | State::Ambiguous) => {
                snapshot.insert(key.to_string(), None);
            }
            None => {
                snapshot.remove(key);
            }
        }
    }
    fn apply_define(
        defs: &mut HashMap<String, State>,
        snapshot: &mut HashMap<String, Option<String>>,
        key: String,
        value: &str,
        guarded: bool,
        policy: MacroDuplicatePolicy,
    ) {
        let next = if guarded {
            match defs.get(&key) {
                // Restating the literal value in force changes
                // nothing either way. A body carrying macro
                // references is no restatement: what it
                // references can still change.
                Some(State::Value(existing)) if existing == value && !value.contains('%') => {
                    return;
                }
                Some(State::Ambiguous) => return,
                _ => State::Guarded,
            }
        } else {
            match (policy, defs.get(&key)) {
                (MacroDuplicatePolicy::Ambiguous, Some(State::Value(existing)))
                    if existing != value =>
                {
                    State::Ambiguous
                }
                (MacroDuplicatePolicy::Ambiguous, Some(State::Ambiguous)) => return,
                _ => State::Value(value.to_string()),
            }
        };
        sync(snapshot, &key, Some(&next));
        defs.insert(key, next);
    }
    fn apply_undefine(
        defs: &mut HashMap<String, State>,
        snapshot: &mut HashMap<String, Option<String>>,
        key: &str,
        guarded: bool,
    ) {
        if key == "nil" {
            // `%{nil}` is RPM's empty macro; undefining it
            // must not leave the expander reading it as
            // defined. A guarded tombstone fails closed.
            defs.insert(key.to_string(), State::Guarded);
            sync(snapshot, key, Some(&State::Guarded));
            return;
        }
        if guarded {
            match defs.get(key) {
                // Removing an absent macro, or one already
                // unresolvable, changes nothing either way.
                None | Some(State::Guarded | State::Ambiguous) => {}
                Some(State::Value(_)) => {
                    defs.insert(key.to_string(), State::Guarded);
                    sync(snapshot, key, Some(&State::Guarded));
                }
            }
        } else {
            defs.remove(key);
            sync(snapshot, key, None);
        }
    }
    // Poison a duplicated tag's macro under every
    // spelling in force: the version macro answers to
    // any case, so a `%define VERSION` standing before
    // the duplicate must not stay definite beside the
    // poisoned canonical name.
    fn poison_duplicated(
        defs: &mut HashMap<String, State>,
        snapshot: &mut HashMap<String, Option<String>>,
        name: &str,
    ) {
        let mut keys: Vec<String> = defs
            .keys()
            .filter(|key| {
                key.as_str() == name
                    || (name.eq_ignore_ascii_case("version") && key.eq_ignore_ascii_case("version"))
            })
            .cloned()
            .collect();
        if !keys.iter().any(|key| key == name) {
            keys.push(name.to_string());
        }
        if name.eq_ignore_ascii_case("version") && !keys.iter().any(|key| key == "version") {
            keys.push("version".to_string());
        }
        for key in keys {
            if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                defs.insert(key.clone(), State::Guarded);
                sync(snapshot, &key, Some(&State::Guarded));
            }
        }
    }
    let mut defs: HashMap<String, State> = HashMap::new();
    let mut snapshot: HashMap<String, Option<String>> = HashMap::new();
    // Tag macros already seeded unguarded: a define or
    // undefine of the macro clears the seed, the macro is
    // the define's from there. The frozen slot is
    // separate: the first unguarded tag takes it for
    // good, whatever defines or duplicate tags follow,
    // and every guarded tag value counts against it —
    // `None` here is a poisoned slot, where guarded tags
    // disagreed with each other, so no unguarded value
    // can match them all. A define never erases a
    // guarded tag that may already have taken the slot.
    let mut seeded_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut guarded_slot_tags: HashMap<String, Option<Option<String>>> = HashMap::new();
    let mut slot_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
    // `%bcond_override_default` names whose `with_<name>`
    // stays unresolvable through a later bcond.
    let mut overridden_bconds: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Numbered families a macro-numbered tag may duplicate:
    // no slot of the family reads definite while one stands.
    let mut macro_numbered_families: std::collections::HashSet<&'static str> =
        std::collections::HashSet::new();
    // Plain tag keys a macro-named tag may duplicate.
    let mut macro_named_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Tag macros an unguarded duplicate tag poisoned for
    // good: rpm rejects the spec outright, so no later
    // define, global, or undefine resolves the macro
    // definite again.
    let mut duplicated_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
    #[allow(clippy::too_many_arguments)]
    fn apply_embedded_poisons(
        line: &str,
        defs: &mut HashMap<String, State>,
        snapshot: &mut HashMap<String, Option<String>>,
        seeded_tags: &mut std::collections::HashSet<String>,
        overridden_bconds: &mut std::collections::HashSet<String>,
        macro_named_keys: &mut std::collections::HashSet<String>,
        tag_values: &mut HashMap<String, String>,
        macro_numbered_families: &mut std::collections::HashSet<&'static str>,
    ) {
        let (emitted_keys, emitted_families) = emitted_tag_keys(line);
        for prefix in emitted_families {
            // Scan once per family: later family keys seed
            // guarded through `macro_numbered_families`, and
            // a later define/undefine of a family key
            // tombstones at its own branch, so a repeat
            // scan would only re-tombstone the same keys.
            if !macro_numbered_families.insert(prefix) {
                continue;
            }
            let family_keys: Vec<String> = defs
                .keys()
                .chain(tag_values.keys())
                .filter(|key| numbered_family(key) == Some(prefix))
                .cloned()
                .collect();
            for key in family_keys {
                macro_named_keys.insert(key.clone());
                tag_values.remove(&key);
                seeded_tags.remove(&key);
                if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                    defs.insert(key.clone(), State::Guarded);
                    sync(snapshot, &key, Some(&State::Guarded));
                }
            }
        }
        for key in emitted_keys {
            macro_named_keys.insert(key.clone());
            tag_values.remove(&key);
            seeded_tags.remove(&key);
            if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                defs.insert(key.clone(), State::Guarded);
                sync(snapshot, &key, Some(&State::Guarded));
            }
        }
        for poison in embedded_directive_poisons(line) {
            let key = match poison {
                EmbeddedPoison::Macro(name) => name,
                EmbeddedPoison::Bcond(name) => {
                    overridden_bconds.insert(name.clone());
                    format!("with_{name}")
                }
            };
            // The version macro answers to its canonical
            // lowercase name whichever case spelled it, as
            // the head forms read it.
            let keys: &[String] = if key.eq_ignore_ascii_case("version") && key != "version" {
                &[key.clone(), "version".to_string()]
            } else {
                std::slice::from_ref(&key)
            };
            for key in keys {
                seeded_tags.remove(key);
                tag_values.remove(key);
                if !matches!(defs.get(key), Some(State::Ambiguous)) {
                    defs.insert(key.clone(), State::Guarded);
                    sync(snapshot, key, Some(&State::Guarded));
                }
            }
        }
    }
    // One budget for the whole collect: every `%global`
    // snapshot and tag seed draws on it, so neither the
    // expansion work nor the retained snapshot bytes scale
    // with the preamble line count.
    let mut budget = CollectBudget::default();
    let mut tag_values: HashMap<String, String> = HashMap::new();
    for (line, guarded) in lines {
        // Embedded poisons apply before the head branch so
        // its snapshots and gates read them, and again
        // after it so a head `%undefine` or `%define` on
        // the same line cannot erase the embedded
        // directive's target back to a definite reading.
        // The branches that `continue` change no poison
        // target, so the before application stands there.
        apply_embedded_poisons(
            line,
            &mut defs,
            &mut snapshot,
            &mut seeded_tags,
            &mut overridden_bconds,
            &mut macro_named_keys,
            &mut tag_values,
            &mut macro_numbered_families,
        );
        if let Some(name) = spec_macro_undefinition(line) {
            if duplicated_tags.contains(&name)
                || (name.eq_ignore_ascii_case("version") && duplicated_tags.contains("version"))
            {
                // Undefining a duplicated tag's macro does
                // not un-reject the spec: the poison stands
                // for a later define to meet.
                poison_duplicated(&mut defs, &mut snapshot, &name);
                apply_embedded_poisons(
                    line,
                    &mut defs,
                    &mut snapshot,
                    &mut seeded_tags,
                    &mut overridden_bconds,
                    &mut macro_named_keys,
                    &mut tag_values,
                    &mut macro_numbered_families,
                );
                continue;
            }
            seeded_tags.remove(&name);
            if !*guarded && let Some(bcond) = name.strip_prefix("with_") {
                overridden_bconds.remove(bcond);
            }
            // The `version` macro also answers to its canonical
            // lowercase name, whichever case named it.
            if policy == MacroDuplicatePolicy::LastWins && name.eq_ignore_ascii_case("version") {
                apply_undefine(&mut defs, &mut snapshot, "version", *guarded);
            }
            apply_undefine(&mut defs, &mut snapshot, &name, *guarded);
            if numbered_family(&name).is_some_and(|family| macro_numbered_families.contains(family))
                && !matches!(defs.get(&name), Some(State::Ambiguous))
            {
                defs.insert(name.clone(), State::Guarded);
                sync(&mut snapshot, &name, Some(&State::Guarded));
            }
        } else if let Some((name, value, global, poison)) = spec_macro_definition_parts(line) {
            // A definition whose body continues on the next
            // line is unresolved until its full body can be
            // modeled: storing the first line alone would
            // expand to truncated text.
            let poison = poison || line_continues(line);
            if duplicated_tags.contains(&name)
                || (name.eq_ignore_ascii_case("version") && duplicated_tags.contains("version"))
            {
                // A define of a duplicated tag's macro
                // cannot launder it definite: rpm rejects
                // the spec, so the macro stays
                // unresolvable and anything expanding it
                // stays unresolvable with it.
                poison_duplicated(&mut defs, &mut snapshot, &name);
                apply_embedded_poisons(
                    line,
                    &mut defs,
                    &mut snapshot,
                    &mut seeded_tags,
                    &mut overridden_bconds,
                    &mut macro_named_keys,
                    &mut tag_values,
                    &mut macro_numbered_families,
                );
                continue;
            }
            if !*guarded && let Some(bcond) = name.strip_prefix("with_") {
                overridden_bconds.remove(bcond);
            }
            let value = value.unwrap_or_default();
            // RPM timing: a `%global` body expands when it is
            // defined, a `%define` body when it is used. An
            // unguarded global therefore snapshots the
            // definitions in force here — a later redefinition
            // or undefinition cannot change it, while a macro
            // not yet defined (or an escaped `%%{name}`, whose
            // escape the snapshot consumes) stays literal in
            // the snapshot and expands at use. A snapshot that
            // captured a value this reader cannot know —
            // guarded, ambiguous, rpm-evaluated, over budget,
            // even through another define — is unresolvable
            // like a guarded definition, never laundered into
            // a plausible value by a later redefinition. The
            // ambiguous policy keeps `%{version}` literal
            // through the snapshot, as it does at use.
            let (value, guarded) = if poison {
                (value, true)
            } else if global && !guarded {
                match expand_spec_macros_checked(
                    &value,
                    &snapshot,
                    policy.preserve_version(),
                    &mut budget,
                ) {
                    Some(expanded) => (expanded, false),
                    None => (value, true),
                }
            } else {
                (value, *guarded)
            };
            // A define after a tag overrides the tag's macro
            // outright, in either duplicate policy: the seed
            // is not a competing definition. The seed stays
            // in force until here, so a `%global` snapshot
            // above expands against it, and a guarded define
            // restating it exactly changes nothing either
            // way instead of losing the seeded value.
            let restates_seed = guarded
                && seeded_tags.contains(name.as_str())
                && !value.contains('%')
                && matches!(defs.get(&name), Some(State::Value(existing)) if *existing == value);
            if seeded_tags.contains(name.as_str()) && !restates_seed {
                defs.remove(&name);
                sync(&mut snapshot, &name, None);
                seeded_tags.remove(&name);
            }
            if policy == MacroDuplicatePolicy::LastWins && name.eq_ignore_ascii_case("version") {
                apply_define(
                    &mut defs,
                    &mut snapshot,
                    "version".to_string(),
                    &value,
                    guarded,
                    policy,
                );
            }
            let defined_name = name.clone();
            if poison {
                if !matches!(defs.get(&name), Some(State::Ambiguous)) {
                    defs.insert(name.clone(), State::Guarded);
                    sync(&mut snapshot, &name, Some(&State::Guarded));
                }
            } else {
                apply_define(&mut defs, &mut snapshot, name, &value, guarded, policy);
            }
            if numbered_family(&defined_name)
                .is_some_and(|family| macro_numbered_families.contains(family))
                && !matches!(defs.get(&defined_name), Some(State::Ambiguous))
            {
                tag_values.remove(&defined_name);
                defs.insert(defined_name.clone(), State::Guarded);
                sync(&mut snapshot, &defined_name, Some(&State::Guarded));
            }
        } else if let Some(name) = spec_keyword_name(line, "%bcond") {
            // Plain `%bcond name default`: the default this
            // reader does not evaluate, so `with_<name>` is
            // unresolvable instead of guessed.
            overridden_bconds.insert(name.clone());
            let key = format!("with_{name}");
            if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                defs.insert(key.clone(), State::Guarded);
                sync(&mut snapshot, &key, Some(&State::Guarded));
            }
        } else if let Some((name, with)) = spec_bcond(line) {
            if overridden_bconds.contains(&name) {
                // An override already flipped this default
                // to a value this reader does not evaluate:
                // the bcond does not resolve it back.
                let key = format!("with_{name}");
                if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                    defs.insert(key.clone(), State::Guarded);
                    sync(&mut snapshot, &key, Some(&State::Guarded));
                }
                continue;
            }
            // RPM's model: `%bcond_without foo` defines
            // `with_foo` unless `_without_foo` is defined,
            // `%bcond_with foo` defines `with_foo` only when
            // `_with_foo` is defined, and `%{without foo}`
            // reads "not defined with_foo" — there is no
            // `without_foo` macro.
            let (gate, define_when_defined) = if with {
                (format!("_with_{name}"), true)
            } else {
                (format!("_without_{name}"), false)
            };
            let define = match defs.get(&gate) {
                Some(State::Value(_)) => Some(define_when_defined),
                Some(State::Guarded | State::Ambiguous) => None,
                None => Some(!define_when_defined),
            };
            match define {
                Some(true) => apply_define(
                    &mut defs,
                    &mut snapshot,
                    format!("with_{name}"),
                    "1",
                    *guarded,
                    policy,
                ),
                Some(false) => {}
                None => apply_define(
                    &mut defs,
                    &mut snapshot,
                    format!("with_{name}"),
                    "1",
                    true,
                    policy,
                ),
            }
        } else if let Some(name) = spec_bcond_override(line) {
            // `%bcond_override_default` can flip the default
            // this reader does not evaluate: `with_<name>`
            // becomes unresolvable instead of guessed, even
            // when it already reads as the default value.
            overridden_bconds.insert(name.clone());
            let key = format!("with_{name}");
            if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                defs.insert(key.clone(), State::Guarded);
                sync(&mut snapshot, &key, Some(&State::Guarded));
            }
        } else if let Some(seed) = spec_tag_seed(line) {
            let (macro_name, token) = match seed {
                TagSeed::MacroNumbered(prefix) => {
                    // The macro number may duplicate any slot
                    // of the family: poison the slots already
                    // seeded and refuse later ones definite.
                    if !macro_numbered_families.insert(prefix) {
                        continue;
                    }
                    let poisoned: Vec<String> = defs
                        .keys()
                        .chain(tag_values.keys())
                        .filter(|key| numbered_family(key) == Some(prefix))
                        .cloned()
                        .collect();
                    for key in poisoned {
                        tag_values.remove(&key);
                        if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                            defs.insert(key.clone(), State::Guarded);
                            sync(&mut snapshot, &key, Some(&State::Guarded));
                        }
                    }
                    continue;
                }
                TagSeed::MacroNamed(key) => {
                    // The macro may spell this tag: poison
                    // the slot already seeded and refuse a
                    // later seed definite.
                    macro_named_keys.insert(key.clone());
                    tag_values.remove(&key);
                    if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                        defs.insert(key.clone(), State::Guarded);
                        sync(&mut snapshot, &key, Some(&State::Guarded));
                    }
                    continue;
                }
                TagSeed::Seed(macro_name, token) => (macro_name, token),
            };
            // The preamble tags define their macros where
            // they stand, so a `%global` after them snapshots
            // the tag value and `%{defined version}` sees the
            // tag. The token expands against the definitions
            // in force here; a guarded tag, or a token this
            // reader cannot resolve, seeds an unresolvable
            // macro. The first unguarded tag wins the frozen
            // slot; a guarded tag conflicting with the
            // unguarded one makes the macro unresolvable in
            // either order.
            if !*guarded && slot_tags.contains(&macro_name) {
                // A duplicated tag is rejected by rpm, so
                // neither value is definite: poison the
                // macro and the frozen slot instead of
                // keeping the first reading proven, and
                // record it so no later define or undefine
                // resolves the macro definite again.
                duplicated_tags.insert(macro_name.clone());
                tag_values.remove(&macro_name);
                seeded_tags.remove(&macro_name);
                poison_duplicated(&mut defs, &mut snapshot, &macro_name);
                continue;
            }
            let expanded = token.and_then(|token| {
                expand_spec_macros_checked(
                    &token,
                    &snapshot,
                    policy.preserve_version(),
                    &mut budget,
                )
                .filter(|value| valid_tag_seed(&macro_name, value))
            });
            if *guarded {
                // Two conflicts, checked separately. The
                // slot: a guarded tag naming a different
                // value than the frozen slot may have taken
                // it, so the slot is unresolvable. The
                // macro: a guarded tag standing alone, or
                // restating the slot after the macro
                // diverged, leaves definedness
                // branch-dependent. Only restating both the
                // slot and the value already in force is no
                // conflict.
                let slot_conflict = match (&expanded, tag_values.get(&macro_name)) {
                    (Some(value), Some(slot)) => slot != value,
                    (Some(_), None) => slot_tags.contains(&macro_name),
                    (None, _) => slot_tags.contains(&macro_name),
                };
                let macro_conflict = !matches!(
                    (&expanded, defs.get(&macro_name)),
                    (Some(value), Some(State::Value(existing))) if existing == value
                );
                match guarded_slot_tags.get(&macro_name) {
                    None => {
                        guarded_slot_tags.insert(macro_name.clone(), Some(expanded));
                    }
                    Some(Some(previous)) if *previous != expanded => {
                        guarded_slot_tags.insert(macro_name.clone(), None);
                    }
                    _ => {}
                }
                if slot_conflict {
                    tag_values.remove(&macro_name);
                }
                if macro_conflict && !matches!(defs.get(&macro_name), Some(State::Ambiguous)) {
                    defs.insert(macro_name.clone(), State::Guarded);
                    sync(&mut snapshot, &macro_name, Some(&State::Guarded));
                }
            } else {
                slot_tags.insert(macro_name.clone());
                seeded_tags.insert(macro_name.clone());
                let guarded_conflict = match guarded_slot_tags.get(&macro_name) {
                    Some(Some(guarded_value)) => guarded_value != &expanded,
                    Some(None) => true,
                    None => false,
                } || numbered_family(&macro_name)
                    .is_some_and(|family| macro_numbered_families.contains(family))
                    || macro_named_keys.contains(&macro_name);
                match expanded {
                    Some(value) if !guarded_conflict => {
                        tag_values.insert(macro_name.clone(), value.clone());
                        let state = State::Value(value);
                        sync(&mut snapshot, &macro_name, Some(&state));
                        defs.insert(macro_name, state);
                    }
                    _ => {
                        if !matches!(defs.get(&macro_name), Some(State::Ambiguous)) {
                            defs.insert(macro_name.clone(), State::Guarded);
                            sync(&mut snapshot, &macro_name, Some(&State::Guarded));
                        }
                    }
                }
            }
        }
        apply_embedded_poisons(
            line,
            &mut defs,
            &mut snapshot,
            &mut seeded_tags,
            &mut overridden_bconds,
            &mut macro_named_keys,
            &mut tag_values,
            &mut macro_numbered_families,
        );
    }
    (snapshot, tag_values)
}

/// The most bytes one macro-expanded spec value may carry.
/// The values expanded here are a `Version:`, a `Name:`, a
/// `URL:`, and a `Source0:` — all far under this in a real
/// spec; the budget exists so repeated macro references
/// cannot multiply the allocation.
const MAX_EXPANDED_SPEC_VALUE_BYTES: usize = 64 * 1024;

/// The deepest macro nesting expansion follows. A cycle or
/// a chain past this leaves the use literal, so the caller
/// fails closed instead of recursing without bound.
const MAX_MACRO_EXPANSION_DEPTH: usize = 32;

/// Expand the spec's own `%define` / `%global` macros in
/// `value`: `%{name}` and `%name` from the definitions,
/// `%{?name}` and the bare `%?name` empty when undefined,
/// `%!?name` / `%?!name` empty either way,
/// `%{?name:value}` the value when defined and empty
/// when not, `%{!?name:value}` / `%{?!name:value}` the
/// inverse, the bare negated braced form empty either
/// way, an
/// empty conditional value reading as the bare form, and
/// the `%{defined name}` / `%{undefined name}` /
/// `%{with name}` / `%{without name}` builtins answering
/// 1/0. A conditional value may itself carry macros. An
/// unknown plain macro stays literal, and a definition
/// recorded as `None` (an ambiguous duplicate or a guarded
/// definition) or one rpm evaluates (`%(...)`, `%{lua`)
/// is unresolvable, so the caller fails closed instead of
/// reading a wrong-but-plausible value. `%%` is the escape
/// for a literal `%` and is never re-expanded. Expansion is
/// recursive, as RPM's is: a macro body expands in place
/// and the result is never rescanned, so a `%` an expansion
/// produces does not form a macro with the text after it
/// (`%{a}{b}` with `a` = `%` is the literal `%{b}`). With
/// `preserve_version`, `%{version}` is left as written: a
/// source reader reads the tag scheme from it, while a
/// version reader expands it like any other macro. The
/// output is bounded (`MAX_EXPANDED_SPEC_VALUE_BYTES`)
/// and the work and retained bytes draw on the
/// collect-wide `budget`: repeated macro references
/// multiply, so a value that would grow past the budget
/// stays unresolved and the caller fails closed on it
/// instead of allocating the product. `None` when the
/// expansion captured a value this reader cannot know —
/// a guarded or ambiguous macro, one rpm evaluates, an
/// unexpandable form, or an over-budget expansion — so
/// the snapshot/seed is unresolvable instead of a literal
/// leftover a later redefinition could launder. A macro
/// not yet defined stays literal and is not unresolvable:
/// it expands at use, as RPM's snapshot does.
fn expand_spec_macros_checked(
    value: &str,
    defs: &HashMap<String, Option<String>>,
    preserve_version: bool,
    budget: &mut CollectBudget,
) -> Option<String> {
    let max_expansions = MAX_COLLECT_MACRO_EXPANSIONS.saturating_sub(budget.expansions);
    let max_bytes = MAX_EXPANDED_SPEC_VALUE_BYTES
        .min(MAX_COLLECT_RETAINED_BYTES.saturating_sub(budget.retained_bytes));
    let mut expander = Expander::new(defs, preserve_version, max_bytes, max_expansions);
    let mut out: Vec<u8> = Vec::with_capacity(value.len().min(max_bytes));
    let expanded = expander.expand(value, 0, &mut out) && !expander.unresolved;
    // The work is spent either way; the bytes are retained
    // only on success.
    budget.expansions = budget.expansions.saturating_add(expander.expansions);
    if expanded {
        budget.retained_bytes = budget.retained_bytes.saturating_add(out.len());
        String::from_utf8(out).ok()
    } else {
        None
    }
}

/// Expand `value` over collected definitions: the checked
/// expansion the collect itself uses, with a fresh budget.
/// `None` when the expansion captured a value this reader
/// cannot know -- a guarded or ambiguous macro, one rpm
/// evaluates, an unexpandable form, or an over-budget
/// expansion -- so the caller fails closed instead of
/// reading a literal leftover as a value. A macro not in
/// `defs` stays literal and is not unresolvable. With
/// `preserve_version`, `%{version}` is left as written.
pub fn expand_spec_macros(
    value: &str,
    defs: &HashMap<String, Option<String>>,
    preserve_version: bool,
) -> Option<String> {
    expand_spec_macros_checked(value, defs, preserve_version, &mut CollectBudget::default())
}

/// The expansion with its output budget stated, for tests: every
/// append is checked against `max_bytes` before the buffer
/// grows, and an expansion that would exceed it returns the
/// input unresolved instead of the partial expansion.
#[cfg(test)]
fn expand_spec_macros_bounded(
    value: &str,
    defs: &HashMap<String, Option<String>>,
    preserve_version: bool,
    max_bytes: usize,
) -> String {
    let mut expander = Expander::new(defs, preserve_version, max_bytes, MAX_MACRO_EXPANSIONS);
    let mut out: Vec<u8> = Vec::with_capacity(value.len().min(max_bytes));
    if expander.expand(value, 0, &mut out) {
        String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    } else {
        value.to_string()
    }
}

/// The most macro uses one expansion follows. The output
/// budget bounds bytes, not work: a doubling chain ending
/// in an empty macro expands exponentially many empty
/// leaves under it, so the uses are budgeted too and an
/// over-budget expansion stays unresolved.
const MAX_MACRO_EXPANSIONS: usize = 8192;

/// One recursive expansion: the definitions, the output
/// budget, the work budget, whether anything unresolvable
/// was captured along the way, and the per-macro
/// rpm-evaluated verdicts already computed.
struct Expander<'a> {
    defs: &'a HashMap<String, Option<String>>,
    preserve_version: bool,
    max_bytes: usize,
    max_expansions: usize,
    expansions: usize,
    unresolved: bool,
    rpm_evaluated: HashMap<String, bool>,
}

impl<'a> Expander<'a> {
    fn new(
        defs: &'a HashMap<String, Option<String>>,
        preserve_version: bool,
        max_bytes: usize,
        max_expansions: usize,
    ) -> Self {
        Expander {
            defs,
            preserve_version,
            max_bytes,
            max_expansions,
            expansions: 0,
            unresolved: false,
            rpm_evaluated: HashMap::new(),
        }
    }

    /// Append `chunk` only while the output stays within the
    /// budget; false means the expansion is over budget and
    /// the caller returns the input unresolved.
    fn append(&mut self, out: &mut Vec<u8>, chunk: &[u8]) -> bool {
        if chunk.len() > self.max_bytes.saturating_sub(out.len()) {
            self.unresolved = true;
            return false;
        }
        out.extend_from_slice(chunk);
        true
    }

    /// Whether rpm evaluates `name`'s definition
    /// (`%(...)`, `%{lua`), checked once per macro per
    /// expansion: the check scans the whole definition,
    /// so the scan charges the work budget by definition
    /// length — a fresh expander per snapshot or seed
    /// cannot rescan a large definition for free, and
    /// the collect-wide budget bounds the total. `None`
    /// when the charge runs the budget out. The
    /// definitions do not change during an expansion.
    fn def_is_rpm_evaluated(&mut self, name: &str) -> Option<bool> {
        if let Some(&evaluated) = self.rpm_evaluated.get(name) {
            return Some(evaluated);
        }
        let (evaluated, scanned) = match self.defs.get(name) {
            Some(Some(def)) => (
                def.contains("%(") || def.contains("%[") || def.contains("%{lua"),
                def.len(),
            ),
            _ => (false, 0),
        };
        self.rpm_evaluated.insert(name.to_string(), evaluated);
        // Three `contains` scans of the definition.
        self.expansions += scanned / 32;
        if self.expansions > self.max_expansions {
            self.unresolved = true;
            return None;
        }
        Some(evaluated)
    }

    /// Count one macro use against the work budget; false
    /// when it runs out.
    fn count_expansion(&mut self) -> bool {
        self.expansions += 1;
        if self.expansions > self.max_expansions {
            self.unresolved = true;
            return false;
        }
        true
    }

    /// Expand `input` into `out`, recursively. False means a
    /// budget ran out; the caller discards the partial
    /// output and returns the original input unresolved.
    /// Byte-wise: the output is built from slices of the
    /// (valid UTF-8) input and definition values, so it
    /// stays valid UTF-8 without ever decoding a character.
    fn expand(&mut self, input: &str, depth: usize, out: &mut Vec<u8>) -> bool {
        // Charge the scan itself: a discarded conditional
        // body or a huge literal is work even when it
        // expands nothing.
        self.expansions += input.len() / 64;
        if self.expansions > self.max_expansions {
            self.unresolved = true;
            return false;
        }
        let bytes = input.as_bytes();
        let mut i = 0;
        // The matching `}` for every braced opener,
        // computed once on the first one (see
        // `brace_span_matches`).
        let mut brace_matches: Option<HashMap<usize, usize>> = None;
        while i < bytes.len() {
            if bytes[i] != b'%' {
                // Copy the literal run up to the next `%` whole.
                let start = i;
                while i < bytes.len() && bytes[i] != b'%' {
                    i += 1;
                }
                if !self.append(out, &bytes[start..i]) {
                    return false;
                }
                continue;
            }
            if i + 1 >= bytes.len() {
                return self.append(out, b"%");
            }
            if bytes[i + 1] == b'%' {
                // `%%` is the escape for a literal `%`: append
                // the percent and never re-expand it, so a
                // following `{name}` stays literal text.
                if !self.append(out, b"%") {
                    return false;
                }
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'(' || bytes[i + 1] == b'[' {
                // `%(...)` / `%[...]` is rpm-evaluated, written
                // directly in the value or reached through a
                // conditional branch taken here: captured
                // unknown, never a concrete literal. The
                // escaped `%%(` above stays a literal percent.
                self.unresolved = true;
                if !self.append(out, b"%") {
                    return false;
                }
                i += 1;
                continue;
            }
            if bytes[i + 1] == b'{' {
                // The matching close from the span model,
                // so a conditional value carrying a macro
                // (`%{?dist:%{sfx}}`) or a quoted closer
                // (`%{?x:"}"}`) parses whole.
                let matches = brace_matches.get_or_insert_with(|| brace_span_matches(input));
                let Some(&close) = matches.get(&(i + 1)) else {
                    if !self.append(out, b"%") {
                        return false;
                    }
                    i += 1;
                    continue;
                };
                let inner = &input[i + 2..close];
                let literal = &input[i..=close];
                if !self.count_expansion() || !self.expand_braced(inner, literal, depth, out) {
                    return false;
                }
                i = close + 1;
                continue;
            }
            if bytes[i + 1] == b'?' || bytes[i + 1] == b'!' {
                // Bare conditional prefixes: `%?name` is the
                // definition when defined and empty when not,
                // `%!?name` / `%?!name` empty either way --
                // the braced bare forms without braces. A
                // `%!` with no `?` is no form this reader
                // expands, so a name after it stays
                // unresolved instead of reading as a
                // definite literal.
                let negated = input[i + 1..].starts_with("!?") || input[i + 1..].starts_with("?!");
                if bytes[i + 1] == b'!' && !negated {
                    if bytes.get(i + 2).is_some_and(|next| {
                        next.is_ascii_alphanumeric() || *next == b'_' || *next == b'{'
                    }) {
                        self.unresolved = true;
                    }
                    if !self.append(out, b"%") {
                        return false;
                    }
                    i += 1;
                    continue;
                }
                let prefix_len = if negated { 3 } else { 2 };
                let rest = &input[i + prefix_len..];
                let len = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .map(char::len_utf8)
                    .sum::<usize>();
                if len == 0 {
                    self.unresolved = true;
                    if !self.append(out, &bytes[i..i + prefix_len]) {
                        return false;
                    }
                    i += prefix_len;
                    continue;
                }
                let name = &rest[..len];
                let literal = &input[i..i + prefix_len + len];
                if !self.count_expansion()
                    || !self.expand_bare_conditional(name, negated, literal, depth, out)
                {
                    return false;
                }
                i += prefix_len + len;
                continue;
            }
            // Bare `%name`.
            let rest = &input[i + 1..];
            let len = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .map(char::len_utf8)
                .sum::<usize>();
            if len == 0 {
                if !self.append(out, b"%") {
                    return false;
                }
                i += 1;
                continue;
            }
            let name = &rest[..len];
            let literal = &input[i..i + 1 + len];
            if !self.count_expansion() || !self.expand_plain(name, literal, depth, out) {
                return false;
            }
            i += 1 + len;
        }
        true
    }

    /// Expand one plain macro use (`%name` or `%{name}`):
    /// the definition, expanded recursively, or the literal
    /// use when the macro is unknown, unresolvable,
    /// rpm-evaluated, preserved, or nested past the depth
    /// bound. `%{nil}` is RPM's empty macro.
    fn expand_plain(&mut self, name: &str, literal: &str, depth: usize, out: &mut Vec<u8>) -> bool {
        if self.preserve_version && name.eq_ignore_ascii_case("version") {
            return self.append(out, literal.as_bytes());
        }
        // The definition borrows for `'a`, not for the
        // `&mut self` call, so it expands in place without
        // a per-reference clone.
        let defs = self.defs;
        match defs.get(name) {
            Some(Some(def)) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                if self.def_is_rpm_evaluated(name) != Some(false) {
                    self.unresolved = true;
                    self.append(out, literal.as_bytes())
                } else {
                    self.expand(def, depth + 1, out)
                }
            }
            None if name == "nil" => true,
            Some(_) => {
                // Guarded/ambiguous, or nested past the depth
                // bound: captured unknown, not merely absent.
                self.unresolved = true;
                self.append(out, literal.as_bytes())
            }
            None => self.append(out, literal.as_bytes()),
        }
    }

    /// Expand one bare conditional use (`%?name` /
    /// `%!?name`): the definition when defined, empty when
    /// not, and the negated form empty either way. A
    /// guarded or ambiguous definition is unresolved for
    /// the positive form, exactly as the braced bare form;
    /// `%{nil}` counts as defined (empty).
    fn expand_bare_conditional(
        &mut self,
        name: &str,
        negated: bool,
        literal: &str,
        depth: usize,
        out: &mut Vec<u8>,
    ) -> bool {
        if self.preserve_version && name.eq_ignore_ascii_case("version") {
            return self.append(out, literal.as_bytes());
        }
        if negated {
            return true;
        }
        let defs = self.defs;
        match defs.get(name) {
            Some(Some(def)) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                if self.def_is_rpm_evaluated(name) != Some(false) {
                    self.unresolved = true;
                    self.append(out, literal.as_bytes())
                } else {
                    self.expand(def, depth + 1, out)
                }
            }
            None => true,
            Some(_) => {
                self.unresolved = true;
                self.append(out, literal.as_bytes())
            }
        }
    }

    /// Expand one braced macro use, `inner` being the text
    /// between the braces and `literal` the whole
    /// `%{...}`: the conditional forms, the defined/with
    /// builtins, and plain `%{name}`. A form this reader
    /// does not expand (`%{lua:...}`, `%{name:value}`
    /// without the `?`) stays literal, so the caller fails
    /// closed.
    fn expand_braced(
        &mut self,
        inner: &str,
        literal: &str,
        depth: usize,
        out: &mut Vec<u8>,
    ) -> bool {
        // `%{defined name}`, `%{undefined name}`,
        // `%{with name}`, `%{without name}` answer 1/0:
        // `with` is "defined with_<name>", `without` its
        // negation. A guarded or ambiguous definition is
        // neither known-defined nor known-absent, so the use
        // stays literal. `%{nil}` counts as defined.
        let mut builtin_parts = inner.split_ascii_whitespace();
        let builtin_form = match (
            builtin_parts.next(),
            builtin_parts.next(),
            builtin_parts.next(),
        ) {
            (Some(builtin), Some(name), None)
                if matches!(builtin, "defined" | "undefined" | "with" | "without")
                    && valid_macro_name(name) =>
            {
                Some((builtin, name))
            }
            _ => None,
        };
        if let Some((builtin, name)) = builtin_form {
            let key = match builtin {
                "with" | "without" => format!("with_{name}"),
                _ => name.to_string(),
            };
            let answer = match self.defs.get(&key) {
                Some(Some(_)) => Some(true),
                None if builtin == "defined" || builtin == "undefined" => Some(name == "nil"),
                None => Some(false),
                Some(None) => None,
            };
            return match answer {
                Some(defined) => {
                    let yes = defined == matches!(builtin, "defined" | "with");
                    self.append(out, if yes { b"1" } else { b"0" })
                }
                None => {
                    self.unresolved = true;
                    self.append(out, literal.as_bytes())
                }
            };
        }
        let (negated, body) = match inner
            .strip_prefix("!?")
            .or_else(|| inner.strip_prefix("?!"))
        {
            Some(rest) => (true, rest),
            None => (false, inner),
        };
        let (conditional, body) = match body.strip_prefix('?') {
            Some(rest) => (true, rest),
            None if negated => (true, body),
            None => (false, body),
        };
        let (name, conditional_value) = match body.split_once(':') {
            Some((name, text)) if conditional => {
                // An empty conditional value is the bare
                // form: `%{?name:}` expands the definition
                // itself.
                (name, (!text.is_empty()).then_some(text))
            }
            Some(_) => (body, None),
            None => (body, None),
        };
        if !valid_macro_name(name) {
            self.unresolved = true;
            return self.append(out, literal.as_bytes());
        }
        if !conditional {
            return self.expand_plain(name, literal, depth, out);
        }
        if self.preserve_version && name.eq_ignore_ascii_case("version") {
            return self.append(out, literal.as_bytes());
        }
        // `%{nil}` counts as defined (empty), so its
        // conditional forms take the defined branch.
        enum Definition<'a> {
            Defined(&'a str),
            Unresolvable,
            Undefined,
        }
        let defs = self.defs;
        let definition = match defs.get(name) {
            Some(Some(def)) => Definition::Defined(def),
            Some(None) => Definition::Unresolvable,
            None if name == "nil" => Definition::Defined(""),
            None => Definition::Undefined,
        };
        match (definition, negated, conditional_value) {
            // Defined: `%{?name:value}` expands the value,
            // `%{!?name...}` nothing, and the bare `%{?name}`
            // the definition itself — unless rpm evaluates
            // it.
            (Definition::Defined(_), false, Some(text)) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                self.expand(text, depth + 1, out)
            }
            (Definition::Defined(_), true, _) => true,
            (Definition::Defined(def), false, None) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                if self.def_is_rpm_evaluated(name) != Some(false) {
                    self.unresolved = true;
                    self.append(out, literal.as_bytes())
                } else {
                    self.expand(def, depth + 1, out)
                }
            }
            // Undefined: `%{?name...}` expands nothing,
            // `%{!?name:value}` the value, `%{!?name}`
            // nothing.
            (Definition::Undefined, false, _) => true,
            (Definition::Undefined, true, Some(text)) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                self.expand(text, depth + 1, out)
            }
            (Definition::Undefined, true, None) => true,
            // A guarded or ambiguous definition: the branch
            // depends on a condition this reader does not
            // evaluate, except the bare negated form, which
            // is empty either way.
            (Definition::Unresolvable, true, None) => true,
            _ => {
                self.unresolved = true;
                self.append(out, literal.as_bytes())
            }
        }
    }
}

/// The index of the `}` closing a brace opened before
/// `start` at `depth`, scanning only to that closer: a
/// single token's end never rescans the suffix past it.
fn scan_brace_close(bytes: &[u8], start: usize, mut depth: usize) -> Option<usize> {
    for (at, byte) in bytes.iter().enumerate().skip(start) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// The matching `}` index for every exact closed
/// brace span in `input`, by its `{` index, from the
/// document span model under one shared
/// quote-simulation budget. Naive brace counting
/// closes at a quoted closer (`%{?x:"}"}` reads its
/// inner as `?x:"`), expanding a truncated plausible
/// value; the span model ends the token at its real
/// closer. Searching from each braced opener instead
/// rescans the suffix per opener, quadratic on
/// repeated unclosed openers (`%{` repeated), and an
/// unclosed opener charges no macro use, so neither
/// budget bounds that scanning: the whole matching
/// is computed once, in one span scan. A later opener
/// can still match when an earlier one does not
/// (`%{unclosed %{a}`), and an unclosed or inexact
/// span matches nothing, so its opener stays literal
/// instead of expanding by the fallback end.
fn brace_span_matches(input: &str) -> HashMap<usize, usize> {
    let mut budget = input.len().saturating_mul(8).saturating_add(4096);
    let (spans, _work) = macro_spans_budgeted(input, &mut budget);
    spans
        .into_iter()
        .filter(|span| span.kind == MacroKind::Brace && span.exact && span.closed)
        .map(|span| (span.span.start + 1, span.span.end - 1))
        .collect()
}

/// True for a macro name this reader expands: non-empty,
/// ASCII alphanumerics and `_`.
fn valid_macro_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// One preamble tag as the frozen-tag machinery reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrozenTag {
    /// No unguarded or guarded tag line stands in the preamble.
    Absent,
    /// The frozen value: expanded where the tag stands, never
    /// against the final definitions.
    Value(String),
    /// A duplicated tag, a guarded tag, or a present-but-empty
    /// tag: which value RPM would take is not guessed here.
    /// Duplicates are ambiguous even when they spell the same
    /// raw value — identical macro spelling can expand
    /// differently after a redefinition between the tags, and
    /// rpmspec rejects a duplicated tag outright.
    Ambiguous,
}

/// The normalized seed key a frozen lookup counts
/// occurrences by: a numbered family spelling (`SOURCE`,
/// `source00`, `Patch0`) normalizes to its slot key, a
/// plain seed tag to its lowercase macro name, and any
/// other name stands as written for the generic tag
/// reader.
fn frozen_tag_key(macro_name: &str) -> String {
    for prefix in ["SOURCE", "PATCH"] {
        if let Some(rest) = strip_ascii_case_prefix(macro_name, prefix)
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            let number = rest.trim_start_matches('0');
            let number = if number.is_empty() { "0" } else { number };
            return format!("{prefix}{number}");
        }
    }
    let lower = macro_name.to_ascii_lowercase();
    if PLAIN_TAG_KEYS.contains(&lower.as_str()) {
        lower
    } else {
        macro_name.to_string()
    }
}

/// The frozen reading of one preamble tag (`macro_name`
/// without the colon, e.g. `version` or `SOURCE0`):
/// exactly one unguarded, non-empty occurrence reads as
/// its frozen value, no occurrence is absent, and a
/// guarded, present-but-empty, or duplicated tag is
/// ambiguous. Occurrences count by the seed parser's
/// normalized key, so bare and zero-padded numbered
/// spellings, whitespace before the colon, and a
/// macro-numbered spelling that may take the slot all
/// count against it instead of reading absent or unique.
pub fn frozen_spec_tag(
    lines: &[(&str, bool)],
    tag_values: &HashMap<String, String>,
    macro_name: &str,
) -> FrozenTag {
    let key = frozen_tag_key(macro_name);
    let seedable = numbered_family(&key).is_some() || PLAIN_TAG_KEYS.contains(&key.as_str());
    let mut occurrences = lines.iter().filter_map(|(line, guarded)| {
        if emitted_tags(line).iter().any(|emitted| match emitted {
            EmittedTag::All => true,
            EmittedTag::Family(prefix) => numbered_family(&key) == Some(*prefix),
            EmittedTag::Literal(literal) => {
                frozen_tag_key(literal) == key || literal.eq_ignore_ascii_case(macro_name)
            }
        }) {
            return Some((true, None));
        }
        match spec_tag_seed(line) {
            Some(TagSeed::Seed(seed_key, value)) if seed_key == key => Some((*guarded, value)),
            Some(TagSeed::MacroNumbered(prefix)) if numbered_family(&key) == Some(prefix) => {
                Some((true, None))
            }
            Some(TagSeed::MacroNamed(named)) if named == key => Some((true, None)),
            _ if !seedable => {
                if macro_split_tag_literal(line.trim_start())
                    .0
                    .is_some_and(|literal| literal.eq_ignore_ascii_case(macro_name))
                {
                    Some((true, None))
                } else {
                    spec_tag_presence(line, &format!("{macro_name}:"))
                        .map(|value| (*guarded, value))
                }
            }
            _ => None,
        }
    });
    // Exactly one unguarded, non-empty occurrence reads as a
    // value; no occurrence is absent, and a guarded,
    // present-but-empty, or duplicated tag is ambiguous.
    let raw = match (occurrences.next(), occurrences.next()) {
        (None, _) => return FrozenTag::Absent,
        (Some((false, Some(raw))), None) => raw,
        _ => return FrozenTag::Ambiguous,
    };
    match tag_values.get(&key) {
        Some(expanded) => FrozenTag::Value(expanded.clone()),
        // No frozen value: the tag spelling itself is the
        // reading. Every consumer validates it (version and
        // release charset, epoch digits, package name), so an
        // unexpandable macro or an invalid seed spelling
        // reads malformed there, never as a plausible value.
        None => FrozenTag::Value(raw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frozen(spec: &str, policy: MacroDuplicatePolicy, macro_name: &str) -> FrozenTag {
        let lines = spec_preamble_lines(spec);
        let (_defs, tag_values) = collect_spec_macros_and_tags(&lines, policy);
        frozen_spec_tag(&lines, &tag_values, macro_name)
    }

    #[test]
    fn duplicated_tag_macro_never_resolves_definite() {
        // rpm rejects a duplicated tag outright, so a
        // later define, global, or undefine-then-define
        // cannot launder the macro back to a definite
        // reading, and a macro expanding it stays
        // unresolvable with it.
        for (spec, key) in [
            (
                "Version: 1\nVersion: 2\n%define version 3.0\n%global x %{version}\n",
                "version",
            ),
            ("Version: 1\nVersion: 2\n%global version 3.0\n", "version"),
            ("Version: 1\nVersion: 2\n%define VERSION 3.0\n", "version"),
            (
                "Version: 1\nVersion: 2\n%undefine version\n%define version 3.0\n",
                "version",
            ),
            (
                "%define version 0.9\nVersion: 1\nVersion: 2\n%define version 3.0\n",
                "version",
            ),
            (
                "%define VERSION 0.9\nVersion: 1\nVersion: 2\n%global x %{VERSION}\n",
                "VERSION",
            ),
            (
                "Name: foo\nName: bar\n%define name baz\n%global x %{name}\n",
                "name",
            ),
            (
                "Source0: a.tar.gz\nSource0: b.tar.gz\n%define SOURCE0 c.tar.gz\n",
                "SOURCE0",
            ),
        ] {
            for policy in [
                MacroDuplicatePolicy::LastWins,
                MacroDuplicatePolicy::Ambiguous,
            ] {
                let lines = spec_preamble_lines(spec);
                let (defs, tag_values) = collect_spec_macros_and_tags(&lines, policy);
                assert_eq!(defs.get(key), Some(&None), "{spec} {policy:?}");
                assert!(!tag_values.contains_key(key), "{spec} {policy:?}");
                // The ambiguous policy preserves %{version}
                // literal through a snapshot by design; the
                // version reader must not snapshot it definite.
                if spec.contains("%global x") && policy == MacroDuplicatePolicy::LastWins {
                    assert_eq!(defs.get("x"), Some(&None), "{spec} {policy:?}");
                }
            }
        }
        // A single tag followed by a define still resolves:
        // the define overrides the seed, as before.
        let lines = spec_preamble_lines("Version: 1\n%define version 3.0\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("version"), Some(&Some("3.0".to_string())));
    }

    #[test]
    fn strip_ascii_case_prefix_matches_head_only() {
        assert_eq!(
            strip_ascii_case_prefix("VERSION: 1.0", "version:"),
            Some(" 1.0")
        );
        assert_eq!(
            strip_ascii_case_prefix("Version:1.0", "version:"),
            Some("1.0")
        );
        assert_eq!(strip_ascii_case_prefix("Versions: 1.0", "version:"), None);
        assert_eq!(strip_ascii_case_prefix("ver", "version:"), None);
        // A multi-byte head cannot match an ASCII prefix and
        // must not panic on the boundary.
        assert_eq!(
            strip_ascii_case_prefix("\u{e9}version: 1.0", "version:"),
            None
        );
        // Uppercase section/directive spellings match too.
        assert_eq!(spec_section_header("%CHANGELOG"), Some(true));
        assert_eq!(spec_section_header("%Description"), Some(false));
        // The one section table: sections a hand-kept list
        // misses still end the preamble.
        for section in [
            "%conf",
            "%sepolicy",
            "%end",
            "%triggerprein",
            "%filetrigger",
        ] {
            assert_eq!(spec_section_header(section), Some(false), "{section}");
            assert_eq!(
                frozen(
                    &format!("Name: foo\n{section}\nVersion: 9.9\n"),
                    MacroDuplicatePolicy::LastWins,
                    "version"
                ),
                FrozenTag::Absent,
                "{section}"
            );
        }
        // Openers mark conservatively (`%IF` guards), but
        // only the exact lowercase `%endif` closes: a
        // case-insensitive closer would expose the inactive
        // branch's facts as definite.
        let lines = spec_preamble_lines("%IF 1\nVersion: 1.0\n%ENDIF\nRelease: 1\n");
        assert_eq!(
            lines
                .iter()
                .map(|(_, guarded)| *guarded)
                .collect::<Vec<_>>(),
            vec![false, true, true, true]
        );
        assert_eq!(
            frozen(
                "%if 0\n%ENDIF\nVersion: 9\n%else\nVersion: 1\n%endif\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
        // `%endif` with junk after it closes nothing; a
        // trailing comment still closes.
        assert_eq!(
            frozen(
                "%if 0\nVersion: 9\n%endif junk\nVersion: 1\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
        assert_eq!(
            frozen(
                "%if 0\nVersion: 9\n%endif # comment\nVersion: 1\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
        let lines = spec_preamble_lines("%if 0\nVersion: 9\n%endif # comment\nRelease: 1\n");
        assert!(!lines[3].1, "release after endif comment: {lines:?}");
        // Conditional and expand emission of a tag inside
        // a brace construct counts as an occurrence.
        for (spec, key) in [
            ("Version: 1\n%define x 1\n%{?x:Version: 9}\n", "version"),
            ("Version: 1\n%{expand:Version: 9}\n", "version"),
            ("Source0: a.tar.gz\n%{?x:Source0: b.tar.gz}\n", "SOURCE0"),
            (
                "BuildRequires: a\n%{?x:BuildRequires: b}\n",
                "buildrequires",
            ),
            ("Version: 1\nVer%{?x}sion\u{a0}: 9\n", "version"),
            ("Version: 1\n%{?x:Ver%{?y}sion: 9}\n", "version"),
            ("Version: 1\n%{?x:Version%{?y}: 9}\n", "version"),
            ("Version: 1\n%{?x:%{?y}Version: 9}\n", "version"),
            ("Source0: a.tar.gz\n%{?x:Source%{n}: b.tar.gz}\n", "SOURCE0"),
            ("Source1: a.tar.gz\n%{?x:Source%{n}: b.tar.gz}\n", "SOURCE1"),
            (
                "Source10: a.tar.gz\n%{?x:Source1%{n}: b.tar.gz}\n",
                "SOURCE10",
            ),
            ("Version: 1\n%{?x:Version %{?y}: 9}\n", "version"),
            ("Version: 1\n%{?x:Ver%{?y}sion %{?z}: 9}\n", "version"),
            (
                "Source21: a.tar.gz\n%{?x:Source%{n}1: b.tar.gz}\n",
                "SOURCE21",
            ),
            (
                "Source1: a.tar.gz\n%{?x:Sour%{?y}ce%{n}: b.tar.gz}\n",
                "SOURCE1",
            ),
            (
                "Source12: a.tar.gz\n%{?x:Source%{?y}1%{n}: b.tar.gz}\n",
                "SOURCE12",
            ),
            ("Source21: a.tar.gz\nSource%{n}1: b.tar.gz\n", "SOURCE21"),
            // A quoted closer inside a nested token ends
            // that token alone: the tag spelled after it
            // still stands inside the outer construct, in
            // the conditional, expand, macro-split, and
            // macro-prefixed spellings alike, exactly as
            // the tag spelled before the token does.
            ("Version: 1\n%{?z:%{?x:\"}\"}Version: 9}\n", "version"),
            ("Version: 1\n%{expand:%{?x:\"}\"}Version: 9}\n", "version"),
            ("Version: 1\n%{?z:%{?x:\"}\"}Ver%{?y}sion: 9}\n", "version"),
            ("Version: 1\n%{?z:%{?x:\"}\"}%{?y}Version: 9}\n", "version"),
            ("Version: 1\n%{?z:%{?x:'}'}Version: 9}\n", "version"),
            (
                "Source0: a.tar.gz\n%{?z:%{?x:\"}\"}Source0: b.tar.gz}\n",
                "SOURCE0",
            ),
            (
                "Source0: a.tar.gz\n%{?z:%{?x:\"}\"}Source%{n}: b.tar.gz}\n",
                "SOURCE0",
            ),
        ] {
            assert_eq!(
                frozen(spec, MacroDuplicatePolicy::LastWins, key),
                FrozenTag::Ambiguous,
                "{spec:?}"
            );
        }
        let lines = spec_preamble_lines("%if 0\nVersion: 9\n%endif \nRelease: 1\n");
        assert!(!lines[3].1, "release after endif trailing ws: {lines:?}");
        // The same tag spelled after the outer construct
        // closes emits nothing: the definite tag reads.
        assert_eq!(
            frozen(
                "Version: 1\n# %{?z:%{?x:\"}\"}} Version: 9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("1".to_string())
        );
        // A macro-named second occurrence counts against
        // a generic frozen tag too, not only seedable ones.
        assert_eq!(
            frozen(
                "BuildRequires: a\nBuildRequires%{?x}: b\n",
                MacroDuplicatePolicy::LastWins,
                "buildrequires"
            ),
            FrozenTag::Ambiguous
        );
        let lines = spec_preamble_lines("%if 0\nVersion: 9\n%endif#comment\nRelease: 1\n");
        assert!(!lines[3].1, "release after endif#comment: {lines:?}");
        // Leading exotic whitespace before a tag is
        // present-refused, never absent.
        assert_eq!(
            frozen(
                "\u{a0}Version: 1.0\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
    }

    #[test]
    fn glued_if_expression_guards_the_preamble() {
        // `%if0%{?fedora}` glues the expression to the
        // keyword: the lines it covers are guarded, exactly
        // as under the spaced spelling, and `%else` /
        // a glued `%elif0...` branch stays guarded too.
        for spec in [
            "%if0%{?fedora}\nVersion: 2.0\n%else\nVersion: 1.0\n%endif\nRelease: 1\n",
            "%if0\nVersion: 2.0\n%endif\nRelease: 1\n",
            "%if1%{?fedora}\nVersion: 2.0\n%endif\nRelease: 1\n",
        ] {
            let lines = spec_preamble_lines(spec);
            assert!(
                lines[1..lines.len() - 1]
                    .iter()
                    .all(|(_, guarded)| *guarded),
                "glued guard must cover its branch: {spec:?} -> {lines:?}"
            );
            assert!(!lines[lines.len() - 1].1, "release after endif: {spec:?}");
        }
        // Nested glued guards need both endifs.
        let lines = spec_preamble_lines(
            "%if0%{?a}\n%if 1\nVersion: 2.0\n%endif\nVersion: 3.0\n%endif\nRelease: 1\n",
        );
        assert_eq!(
            lines
                .iter()
                .map(|(_, guarded)| *guarded)
                .collect::<Vec<_>>(),
            vec![false, true, true, true, true, true, false]
        );
        // The longer opener keywords glue the same way:
        // `%ifarch%{?unknown}` guards once the optional
        // macro disappears, so both arms stay guarded.
        for spec in [
            "%ifarch%{?unknown} x86_64\nVersion: 9\n%else\nVersion: 1\n%endif\nRelease: 1\n",
            "%ifnarch%{?unknown} x86_64\nVersion: 9\n%else\nVersion: 1\n%endif\nRelease: 1\n",
            "%ifos%{?unknown} linux\nVersion: 9\n%else\nVersion: 1\n%endif\nRelease: 1\n",
            "%ifnos%{?unknown} linux\nVersion: 9\n%else\nVersion: 1\n%endif\nRelease: 1\n",
        ] {
            let lines = spec_preamble_lines(spec);
            assert!(
                lines[1..lines.len() - 1]
                    .iter()
                    .all(|(_, guarded)| *guarded),
                "glued arch/os guard must cover its branch: {spec:?} -> {lines:?}"
            );
            assert!(!lines[lines.len() - 1].1, "release after endif: {spec:?}");
        }
        // A longer macro name is an invocation, not a guard.
        let lines = spec_preamble_lines("%iffoo\nVersion: 1.0\n");
        assert_eq!(
            lines
                .iter()
                .map(|(_, guarded)| *guarded)
                .collect::<Vec<_>>(),
            vec![false, false]
        );
        // A duplicated tag across branches is ambiguous, and
        // a guarded redefinition leaves the frozen spelling
        // unexpanded for the consumer to refuse.
        assert_eq!(
            frozen(
                "%if0%{?fedora}\nVersion: 2.0\n%else\nVersion: 1.0\n%endif\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
        assert_eq!(
            frozen(
                "%define major 1\n%if0%{?fedora}\n%define major 2\n%endif\nVersion: %{major}.0\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("%{major}.0".to_string())
        );
    }

    #[test]
    fn spec_bcond_lines_match_keyword_prefix() {
        assert_eq!(
            spec_bcond("%bcond_with dist"),
            Some(("dist".to_string(), true))
        );
        // Exact-case like rpm: `%BCOND_WITHOUT` defines nothing.
        assert_eq!(spec_bcond("  %BCOND_WITHOUT dist"), None);
        // A glued spelling is a macro invocation, not a bcond,
        // and the override line is not a bcond either.
        assert_eq!(spec_bcond("%bcond_withdist"), None);
        assert_eq!(spec_bcond("%bcond_withoutdist"), None);
        assert_eq!(spec_bcond("%bcond_override_default dist"), None);
        assert_eq!(
            spec_bcond_override("%bcond_override_default dist"),
            Some("dist".to_string())
        );
        assert_eq!(spec_bcond_override("%bcond_override_defaultdist"), None);
        assert_eq!(spec_bcond("%bcond_with"), None);
    }

    #[test]
    fn definition_keywords_exact_case_and_forms_fail_closed() {
        // Exact-case like rpm: uppercase keywords define,
        // remove, and flip nothing.
        for spec in [
            "%DEFINE x 1.0\nVersion: %{x}\n",
            "%GLOBAL x 1.0\nVersion: %{x}\n",
            "%define x 1.0\n%UNDEFINE x\nVersion: %{x}\n",
            "%BCOND_WITHOUT opt\nVersion: %{with opt}\n",
        ] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            if spec.contains("UNDEFINE") {
                assert_eq!(defs.get("x"), Some(&Some("1.0".to_string())), "{spec}");
            } else {
                assert_ne!(defs.get("x"), Some(&Some("1.0".to_string())), "{spec}");
            }
            assert!(!defs.contains_key("with_opt"), "{spec}");
        }
        // `%define -e` expands at definition time, like
        // `%global`; plain `%define` stays lazy.
        let lines = spec_preamble_lines(
            "%define a 1\n%define -e snap %{a}\n%define lazy %{a}\n%define a 2\n",
        );
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(
            expand_spec_macros("%{snap} %{lazy}", &defs, false).as_deref(),
            Some("1 2")
        );
        // Parametric and brace definitions: parametric poisons
        // its name, brace plain reads through the same grammar.
        for (spec, want) in [
            ("%define greet(n:) hello\n", None),
            ("%{define:x 1.0}\n", Some("1.0")),
            ("%{global:x 1.0}\n", Some("1.0")),
        ] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            let key = if spec.contains("greet") { "greet" } else { "x" };
            assert_eq!(defs.get(key), Some(&want.map(str::to_string)), "{spec}");
        }
        // Trailing text past a brace close poisons the name.
        for spec in ["%{define:x 1}%{?foo}\n", "%{define:x 1}2}\n"] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(defs.get("x"), Some(&None), "{spec}");
        }
        // Plain `%bcond` poisons `with_<name>`.
        let lines = spec_preamble_lines("%bcond opt 1\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("with_opt"), Some(&None));
        // `%[...]` is rpm-evaluated, direct or via a definition.
        assert_eq!(expand_spec_macros("%[1+1]", &defs, false), None);
        let lines = spec_preamble_lines("%define x %[1+1]\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(expand_spec_macros("%{x}", &defs, false), None);
    }

    #[test]
    fn spec_keyword_bare_end_of_line_matches_but_glued_does_not() {
        // Every keyword reader shares this boundary. A bare
        // keyword at the end of the line matches with an empty
        // rest (present, but no following name); a glued
        // spelling is a macro invocation and does not match.
        // The name readers return `None` for both, so the
        // distinction is pinned here, at the shared layer.
        for keyword in [
            "%define",
            "%global",
            "%undefine",
            "%bcond_with",
            "%bcond_without",
            "%bcond_override_default",
        ] {
            assert_eq!(strip_spec_keyword(keyword, keyword), Some(""), "{keyword}");
            assert_eq!(
                strip_spec_keyword(&format!("{keyword} name"), keyword),
                Some(" name"),
                "{keyword}"
            );
            assert_eq!(
                strip_spec_keyword(&format!("{keyword}name"), keyword),
                None,
                "{keyword}"
            );
            assert_eq!(spec_keyword_name(keyword, keyword), None, "{keyword}");
            assert_eq!(
                spec_keyword_name(&format!("{keyword}name"), keyword),
                None,
                "{keyword}"
            );
        }
        // The named readers agree: neither spelling defines,
        // undefines, or bconds anything.
        assert_eq!(spec_macro_definition_parts("%define"), None);
        assert_eq!(spec_macro_definition_parts("%defineversion"), None);
        assert_eq!(spec_macro_definition_parts("%global"), None);
        assert_eq!(spec_macro_undefinition("%undefine"), None);
        assert_eq!(spec_macro_undefinition("%undefineversion"), None);
        assert_eq!(spec_bcond("%bcond_without"), None);
        assert_eq!(spec_bcond_override("%bcond_override_default"), None);
    }

    #[test]
    fn spec_tag_macro_non_ascii_comment_does_not_panic() {
        // The `é` straddles byte 8, the `summary:` prefix
        // length: a preamble comment is not a tag line, and
        // reading it must not panic.
        assert_eq!(spec_tag_macro("# abcdeé comment"), None);
        // The summary seed still reads, case and non-ASCII
        // value preserved.
        assert_eq!(
            spec_tag_macro("Summary: Café Tool"),
            Some(("summary".to_string(), Some("Café Tool".to_string())))
        );
        assert_eq!(
            spec_tag_macro("summary:"),
            Some(("summary".to_string(), None))
        );
    }

    #[test]
    fn frozen_tag_expands_where_it_stands() {
        // A composite version expands against the definitions
        // in force at the tag; a later redefinition does not
        // re-expand it, and a later define overriding the
        // macro does not move the frozen slot.
        assert_eq!(
            frozen(
                "%define major 1\n%define minor 2\nName: foo\nVersion: %{major}.%{minor}\n%define major 9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("1.2".to_string())
        );
        assert_eq!(
            frozen(
                "Name: foo\nVersion: 1.0\n%define version 9.9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("1.0".to_string())
        );
        // Definitions and tags past the first section header
        // are not preamble facts.
        assert_eq!(
            frozen(
                "Name: foo\n%description\nVersion: 9.9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Absent
        );
        // Duplicate, guarded-only, and present-but-empty tags
        // are ambiguous; identical duplicates too.
        for spec in [
            "Version: 1.0\nVersion: 1.0\n",
            "%if 1\nVersion: 1.0\n%endif\n",
            "Version:\n",
            "Version: # comment\n",
        ] {
            assert_eq!(
                frozen(spec, MacroDuplicatePolicy::LastWins, "version"),
                FrozenTag::Ambiguous,
                "{spec:?}"
            );
        }
    }

    #[test]
    fn tag_whitespace_and_numbered_keys_align_seed_and_frozen() {
        // Whitespace may stand before the colon, in the
        // seed parser and the frozen lookup alike.
        assert_eq!(
            frozen(
                "Name: foo\nVersion : 1.0\nRelease\t: 2\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("1.0".to_string())
        );
        assert_eq!(
            frozen(
                "Name: foo\nVersion : 1.0\nRelease\t: 2\n",
                MacroDuplicatePolicy::LastWins,
                "release"
            ),
            FrozenTag::Value("2".to_string())
        );
        assert_eq!(
            spec_tag_macro("Summary : Café Tool"),
            Some(("summary".to_string(), Some("Café Tool".to_string())))
        );
        // Bare and zero-padded Source/Patch spellings are
        // number 0 in both readers: a bare source reads as
        // its value, and a mixed duplicate is ambiguous,
        // never unique.
        for (spec, want) in [
            (
                "Source: foo.tar.gz\n",
                FrozenTag::Value("foo.tar.gz".to_string()),
            ),
            (
                "Source00: foo.tar.gz\n",
                FrozenTag::Value("foo.tar.gz".to_string()),
            ),
            (
                "Source0 : foo.tar.gz\n",
                FrozenTag::Value("foo.tar.gz".to_string()),
            ),
            (
                "Source: a.tar.gz\nSource00: b.tar.gz\n",
                FrozenTag::Ambiguous,
            ),
            (
                "Source0: a.tar.gz\nSource: b.tar.gz\n",
                FrozenTag::Ambiguous,
            ),
            ("Patch: a.patch\nPatch0: b.patch\n", FrozenTag::Ambiguous),
        ] {
            let key = if spec.starts_with("Patch") {
                "PATCH0"
            } else {
                "SOURCE0"
            };
            assert_eq!(
                frozen(spec, MacroDuplicatePolicy::LastWins, key),
                want,
                "{spec:?}"
            );
        }
        // A macro-numbered source may be number 0: it makes
        // the frozen slot ambiguous instead of invisible,
        // in every macro spelling of the number.
        for spec in [
            "Source0: a.tar.gz\nSource%{n}: b.tar.gz\n",
            "Source0: a.tar.gz\nSource%?n: b.tar.gz\n",
            "Source0: a.tar.gz\nSource%!?n: b.tar.gz\n",
            "Source0: a.tar.gz\nSource%?!n: b.tar.gz\n",
            "Patch0: a.patch\nPatch1%?!n: b.patch\n",
            "Source0: a.tar.gz\nSource%!n: b.tar.gz\n",
            "Source0: a.tar.gz\nSource%[0]: b.tar.gz\n",
            "Patch0: a.patch\nPatch1%?n: b.patch\n",
            "Source0: a.tar.gz\nSource%{?x}0: b.tar.gz\n",
            "Source0: a.tar.gz\nSou%{?x}rce0: b.tar.gz\n",
            "Source0: a.tar.gz\nSource0%{?x}0: b.tar.gz\n",
            "Source0: a.tar.gz\nSource%{n}\u{a0}: b.tar.gz\n",
        ] {
            let key = if spec.starts_with("Patch") {
                "PATCH0"
            } else {
                "SOURCE0"
            };
            assert_eq!(
                frozen(spec, MacroDuplicatePolicy::LastWins, key),
                FrozenTag::Ambiguous,
                "{spec:?}"
            );
        }
        // A macro in or before a plain tag name may spell
        // the duplicate tag: the frozen slot is ambiguous,
        // never the definite first value.
        for spec in [
            "Version: 1\nVersion%{?x}: 9\n",
            "Version: 1\nVersion%?x: 9\n",
            "Version: 1\n%{?x}Version: 9\n",
            "Version%{?x}: 9\nVersion: 1\n",
            "Version: 1\nVer%{?x}sion: 9\n",
            // Both negated marker orders spell the same
            // conditional: `%?!x` counts exactly as `%!?x`
            // does, wherever it splits the tag name.
            "Version: 1\nVersion%?!x: 9\n",
            "Version%?!x: 9\nVersion: 1\n",
            "Version: 1\n%?!x Version: 9\n",
            "Version: 1\nVer%?!x sion: 9\n",
            "Version: 1\nV%{?x}ersion: 9\n",
        ] {
            assert_eq!(
                frozen(spec, MacroDuplicatePolicy::LastWins, "version"),
                FrozenTag::Ambiguous,
                "{spec:?}"
            );
        }
    }

    #[test]
    fn global_snapshots_define_expands_lazily() {
        // RPM timing: a `%global` body expands when defined,
        // a `%define` body when used.
        let lines = spec_preamble_lines(
            "%define a 1\n%global snap %{a}\n%define lazy %{a}\n%define a 2\nVersion: 1.0\n",
        );
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(
            expand_spec_macros("%{snap} %{lazy}", &defs, false).as_deref(),
            Some("1 2")
        );
        // An empty definition clears, `%undefine` removes.
        let lines = spec_preamble_lines("%define a 1\n%define a\n%define b 2\n%undefine b\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("a"), Some(&Some(String::new())));
        assert_eq!(defs.get("b"), None);
    }

    #[test]
    fn ambiguous_policy_preserves_version_and_refuses_duplicates() {
        // The source reading: `%{version}` stays as written
        // in the frozen source, and a macro defined twice
        // with different text is unresolvable.
        let spec = "%define ext gz\n%define ext xz\nName: foo\nVersion: 1.0\nSource0: foo-%{version}.tar.%{ext}\n";
        let lines = spec_preamble_lines(spec);
        let (defs, tag_values) =
            collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::Ambiguous);
        assert_eq!(defs.get("ext"), Some(&None));
        assert_eq!(tag_values.get("SOURCE0"), None);
        let spec = "Name: foo\nVersion: 1.0\nSource0: foo-%{version}.tar.gz\n";
        let lines = spec_preamble_lines(spec);
        let (_defs, tag_values) =
            collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::Ambiguous);
        assert_eq!(
            tag_values.get("SOURCE0").map(String::as_str),
            Some("foo-%{version}.tar.gz")
        );
        // The same duplicate under last-wins resolves.
        let lines = spec_preamble_lines("%define ext gz\n%define ext xz\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("ext"), Some(&Some("xz".to_string())));
    }

    #[test]
    fn bcond_model_and_builtins() {
        let lines = spec_preamble_lines(
            "%bcond_without dist\n%bcond_with check\n%bcond_override_default opt\n%bcond_without opt\n",
        );
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(
            expand_spec_macros(
                "%{with dist} %{without dist} %{with check} %{defined with_dist}",
                &defs,
                false
            )
            .as_deref(),
            Some("1 0 0 1")
        );
        // The override leaves `with_opt` unresolvable through
        // the later bcond.
        assert_eq!(expand_spec_macros("%{with opt}", &defs, false), None);
    }

    #[test]
    fn expansion_forms_fail_closed() {
        let lines = spec_preamble_lines("%define a 1\n%if 1\n%define g 2\n%endif\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(
            expand_spec_macros(
                "%a %{a} %{?a} %{?a:yes} %{!?a:no} %{!?missing:yes} %%{a} %{nil}x",
                &defs,
                false
            )
            .as_deref(),
            Some("1 1 1 yes  yes %{a} x")
        );
        // Unknown stays literal; guarded and rpm-evaluated
        // captures are unresolvable, never plausible values.
        assert_eq!(
            expand_spec_macros("%{missing}", &defs, false).as_deref(),
            Some("%{missing}")
        );
        assert_eq!(expand_spec_macros("%{g}", &defs, false), None);
        let lines = spec_preamble_lines("%define sh %(echo 1)\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(expand_spec_macros("%{sh}", &defs, false), None);
        assert_eq!(expand_spec_macros("%{lua:print(1)}", &defs, false), None);
        // A shell form written directly in the value is
        // rpm-evaluated too: unresolvable, never a concrete
        // literal a seed or snapshot retains. The escaped
        // spelling is a literal percent, and a shell form in
        // a discarded conditional branch is never evaluated.
        assert_eq!(expand_spec_macros("%(echo-1)", &defs, false), None);
        assert_eq!(expand_spec_macros("%{?sh:%(echo-1)}", &defs, false), None);
        assert_eq!(
            expand_spec_macros("%%(echo-1)", &defs, false).as_deref(),
            Some("%(echo-1)")
        );
        assert_eq!(
            expand_spec_macros("%{?missing:%(echo-1)}", &defs, false).as_deref(),
            Some("")
        );
        let lines = spec_preamble_lines("Name: foo\nVersion: 1.0\nSource0: %(echo-foo).tar.gz\n");
        let (_defs, tag_values) =
            collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::Ambiguous);
        assert_eq!(tag_values.get("SOURCE0"), None);
        // Bare conditional prefixes expand like the braced
        // bare form, including for a guarded definition:
        // `%?name` is the definition when defined and empty
        // when not, `%!?name` empty either way.
        let lines = spec_preamble_lines("%define mysuffix abc\n%if 1\n%define g 2\n%endif\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(
            expand_spec_macros("1.0%?mysuffix", &defs, false).as_deref(),
            Some("1.0abc")
        );
        assert_eq!(
            expand_spec_macros("[%!?mysuffix][%?unknown][%!?unknown][%!?g]", &defs, false)
                .as_deref(),
            Some("[][][][]")
        );
        assert_eq!(expand_spec_macros("%?g", &defs, false), None);
        // The negated marker reads in either order, bare
        // and braced: empty when defined, the value when
        // not, exactly as the `!?` spelling.
        assert_eq!(
            expand_spec_macros(
                "[%?!mysuffix][%?!unknown][%{?!mysuffix:no}][%{?!unknown:yes}][%{?!mysuffix}]",
                &defs,
                false
            )
            .as_deref(),
            Some("[][][][yes][]")
        );
        assert_eq!(
            expand_spec_macros("%?version", &defs, true).as_deref(),
            Some("%?version")
        );
        // Version preservation covers the case spellings of
        // the reference, not only the lowercase one.
        assert_eq!(
            expand_spec_macros("%{Version} %VERSION %{?Version}", &defs, true).as_deref(),
            Some("%{Version} %VERSION %{?Version}")
        );
    }

    #[test]
    fn negated_conditional_spelling_reads_the_same_in_declarations() {
        // A declaration value carrying the negated
        // conditional freezes identically in either marker
        // order: the value stands when the name is
        // undefined and vanishes when it is defined, bare
        // form included.
        for marker in ["!?", "?!"] {
            let spec = format!(
                "Name: demo\nVersion: 1\nSource0: demo%{{{}flavor:-plain}}.tar.gz\n",
                marker
            );
            assert_eq!(
                frozen(&spec, MacroDuplicatePolicy::Ambiguous, "SOURCE0"),
                FrozenTag::Value("demo-plain.tar.gz".to_string()),
                "{spec}"
            );
            let defined = format!("%define flavor mint\n{spec}");
            assert_eq!(
                frozen(&defined, MacroDuplicatePolicy::Ambiguous, "SOURCE0"),
                FrozenTag::Value("demo.tar.gz".to_string()),
                "{defined}"
            );
            let bare = format!(
                "Name: demo\nVersion: 1\nSource0: demo%{{{}flavor}}.tar.gz\n",
                marker
            );
            assert_eq!(
                frozen(&bare, MacroDuplicatePolicy::Ambiguous, "SOURCE0"),
                FrozenTag::Value("demo.tar.gz".to_string()),
                "{bare}"
            );
            // A conditional statement wrapping a definition
            // guards the defined name the same way in
            // either order: the name is unresolvable, never
            // a definite value and never absent.
            let statement = format!(
                "Name: demo\nVersion: 1\n%{{{}flavor:%global flavor plain}}\nSource0: demo-%{{flavor}}.tar.gz\n",
                marker
            );
            let lines = spec_preamble_lines(&statement);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::Ambiguous);
            assert_eq!(defs.get("flavor"), Some(&None), "{statement}");
        }
    }

    #[test]
    fn continuation_lines_are_not_preamble_facts() {
        // A definition body chains its backslash continuation
        // lines: a tag spelled there is body text, refused
        // like a guarded line, and the chain ends at the
        // first line without a trailing backslash.
        assert_eq!(
            frozen(
                "%define foo bar \\\nVersion: 9.9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
        assert_eq!(
            frozen(
                "%define foo bar \\\n  baz\nVersion: 1.0\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("1.0".to_string())
        );
        // A consuming `%dnl` (indented or mid-text) swallows
        // exactly one continuation line; a column-0 `%dnl`
        // consumes nothing and the next line stands live.
        assert_eq!(
            frozen(
                "  %dnl comment \\\nVersion: 9.9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
        assert_eq!(
            frozen(
                "  %dnl comment \\\nVersion: 9.9 \\\nRelease: 1\n",
                MacroDuplicatePolicy::LastWins,
                "release"
            ),
            FrozenTag::Value("1".to_string())
        );
        assert_eq!(
            frozen(
                "%dnl comment \\\nVersion: 1.0\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("1.0".to_string())
        );
        // A commented or embedded definition opener consumes
        // its continuation the same way: the tag spelled
        // there is body text, never a preamble fact, and
        // the chain runs while lines continue.
        for spec in [
            "# %define foo bar \\\nVersion: 9.9\n",
            "# %define foo bar \\\nVersion: 9.9 \\\nRelease: 9\nVersion: 1.0\n",
            "Summary: %define foo bar \\\nVersion: 9.9\n",
            "# %{define:foo bar \\\nVersion: 9.9\n",
        ] {
            assert_eq!(
                frozen(spec, MacroDuplicatePolicy::LastWins, "version"),
                FrozenTag::Ambiguous,
                "{spec:?}"
            );
        }
        // A commented or embedded directive acts in rpm
        // exactly as the column-0 form does, so its target
        // is unresolved instead of the stale definite
        // reading; the line's own tag still reads.
        for (spec, key) in [
            ("%define foo 1\n# %define foo 2\n", "foo"),
            ("%define foo 1\n# %undefine foo\n", "foo"),
            ("# %bcond_without foo\n", "with_foo"),
            ("Version: 1.0 %define foo 2\n", "foo"),
            ("Version: 1%{define:foo 2}\n", "foo"),
        ] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(defs.get(key), Some(&None), "{spec:?}");
        }
        assert_eq!(
            frozen(
                "Version: 1.0 %define foo 2\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("1.0".to_string())
        );
        // An embedded directive on a head-directive line
        // still poisons: the head branch must not erase it.
        for spec in [
            "%define foo 1\n%undefine foo # %define foo 2\n",
            "%define foo 1\n%undefine foo %{define:foo 2}\n",
            "%define foo 1 # %define foo 2\n",
            // Brace parametric directives execute too, at
            // the head, commented, and embedded.
            "%define foo 1\n%{undefine:foo}\n",
            "%define foo 1\n# %{undefine:foo}\n",
            "%define foo 1\nSummary: s %{undefine:foo}\n",
        ] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(defs.get("foo"), Some(&None), "{spec:?}");
        }
        let lines = spec_preamble_lines("%{bcond_without:foo}\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("with_foo"), Some(&None));
        // Escaped spellings still execute in comments, and
        // the brace bcond name may stand after whitespace.
        for (spec, key) in [
            ("%define foo 1\n# \\%{undefine:foo}\n", "foo"),
            ("%define foo 1\n# \\%undefine foo\n", "foo"),
            ("%{bcond_without: foo}\n", "with_foo"),
            ("%{bcond_without:\tfoo}\n", "with_foo"),
            ("%define foo 1\n# \\%define foo 2\n", "foo"),
            ("%define foo 1\n# \\%global foo 2\n", "foo"),
        ] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(defs.get(key), Some(&None), "{spec:?}");
        }
        // An escaped brace directive spelled first hides
        // nothing: a second, unescaped opener on the same
        // line still opens the continuation, for every
        // brace directive keyword.
        for keyword in ["define", "global", "undefine", "bcond_without"] {
            let spec =
                format!("# \\%{{{keyword}:foo abc}} %{{{keyword}:bar x \\\nVersion: 9.9}}\n");
            let lines = spec_preamble_lines(&spec);
            assert!(lines[1].1, "{spec:?} -> {lines:?}");
            assert_eq!(
                frozen(&spec, MacroDuplicatePolicy::LastWins, "version"),
                FrozenTag::Ambiguous,
                "{spec:?}"
            );
        }
        // A brace opener in the text a `%dnl` discards
        // opens no definition chain: the `%dnl` swallows
        // its one line and the next stands live.
        assert_eq!(
            frozen(
                "# \\%{define:foo abc} %dnl %{define:bar x \\\nVersion: 9.9 \\\nRelease: 1\n",
                MacroDuplicatePolicy::LastWins,
                "release"
            ),
            FrozenTag::Value("1".to_string())
        );
        // The continued definition itself is unresolved
        // until its full body can be modeled: storing the
        // first line alone would expand to truncated text.
        for spec in [
            "%define mytail foo\\\nbar\n",
            "%global mytail foo\\\nbar\n",
            "%define mytail foo \\\nbar\n",
        ] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(defs.get("mytail"), Some(&None), "{spec:?}");
            assert_eq!(
                expand_spec_macros("%{mytail}", &defs, false),
                None,
                "{spec:?}"
            );
        }
    }

    #[test]
    fn emitted_and_embedded_scans_are_work_bounded() {
        // A repeated conditional chain with no tag colon:
        // each `a` after a closer starting a fresh scan
        // over the remaining suffix is quadratic, so the
        // scan work is budgeted and past the budget the
        // line poisons every slot instead of reading the
        // first tag definite.
        let chain = format!("%{{?x:{}}}", "a%{?y}".repeat(2_000));
        for spec in [
            format!("Version: 1\n{chain}\n"),
            format!("{chain}\nVersion: 1\n"),
        ] {
            let started = std::time::Instant::now();
            assert_eq!(
                frozen(&spec, MacroDuplicatePolicy::LastWins, "version"),
                FrozenTag::Ambiguous
            );
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "emitted chain scan took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
        // Plausible repeated constructs stay exact: no
        // budget poisoning, the definite tag still reads.
        let spec = format!("Source0: a.tar.gz\n{}\n", "%{?x:foo} ".repeat(50));
        assert_eq!(
            frozen(&spec, MacroDuplicatePolicy::LastWins, "SOURCE0"),
            FrozenTag::Value("a.tar.gz".to_string())
        );
        // Repeated embedded brace definitions poison their
        // target without rescanning the suffix per opener.
        // The unclosed-brace spelling also exhausts the
        // emitted-tag scan budget -- each body boundary
        // rescans the unclosed suffix -- so every slot
        // poisons there; the unclosed parametric spelling
        // charges only its head, so the definite tag
        // before it still reads.
        for (spec, version) in [
            (
                format!("Version: 1\n{}\n", "%{define:foo x ".repeat(2_000)),
                None,
            ),
            (
                format!("Version: 1\n{}\n", "%{define:foo( ".repeat(2_000)),
                Some("1".to_string()),
            ),
        ] {
            let lines = spec_preamble_lines(&spec);
            let started = std::time::Instant::now();
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(defs.get("foo"), Some(&None));
            assert_eq!(defs.get("version"), Some(&version));
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "embedded scan took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
    }

    #[test]
    fn macro_token_chains_are_linear() {
        // A macro-token chain ending in a form only the
        // token reader consumes (`%[..]`), or in a failed
        // token (`%!:`), reads each token once: retrying a
        // whole-chain consumer per token rescans the chain
        // quadratically. The same chain at a tag head and
        // inside a conditional emission alike.
        for tail in ["%[0]:}", "%!:}"] {
            let spec = format!("Version: 1\n%{{?x:{}{tail}\n", "%a".repeat(32_000));
            let started = std::time::Instant::now();
            assert_eq!(
                frozen(&spec, MacroDuplicatePolicy::LastWins, "version"),
                FrozenTag::Value("1".to_string()),
                "{tail}"
            );
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "emitted token chain {tail} took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
        for (tail, expected) in [
            ("%[0]: 9", FrozenTag::Ambiguous),
            ("%!: 9", FrozenTag::Value("1".to_string())),
        ] {
            let spec = format!("Version: 1\nVersion{}{tail}\n", "%a".repeat(32_000));
            let started = std::time::Instant::now();
            assert_eq!(
                frozen(&spec, MacroDuplicatePolicy::LastWins, "version"),
                expected,
                "{tail}"
            );
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "head token chain {tail} took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
        // A quoted closer inside a braced token ends
        // nothing early: the chain reads the span whole,
        // then the expression token, then the tag colon.
        assert_eq!(
            frozen(
                "Version: 1\nVersion%{?x:\"}\"}%[0]: 9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
        // A chain of quoted-closer tokens reads each token
        // once: the quote simulation budget is shared over
        // the chain instead of resetting per token and
        // rescanning the quote-bearing suffix for its line
        // end. The same chain at a tag head, inside a
        // conditional emission, in a comment, and in a tag
        // value alike.
        let quoted = "%{?x:\"}\"}".repeat(32_000);
        for (spec, expected) in [
            (
                format!("Version: 1\nVersion{quoted}%[0]: 9\n"),
                FrozenTag::Ambiguous,
            ),
            (
                format!("Version: 1\nVersion{quoted}: 9\n"),
                FrozenTag::Ambiguous,
            ),
            (
                format!("Version: 1\n%{{?z:Version{quoted}: 9}}\n"),
                FrozenTag::Ambiguous,
            ),
            (
                format!("Version: 1\n%{{?z:{quoted}Version: 9}}\n"),
                FrozenTag::Ambiguous,
            ),
            (
                format!("# {quoted}\nVersion: 1\n"),
                FrozenTag::Value("1".to_string()),
            ),
            (
                format!("Summary: {quoted}\nVersion: 1\n"),
                FrozenTag::Value("1".to_string()),
            ),
        ] {
            let started = std::time::Instant::now();
            assert_eq!(
                frozen(&spec, MacroDuplicatePolicy::LastWins, "version"),
                expected
            );
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "quoted-closer chain scan took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
    }

    #[test]
    fn quoted_closers_do_not_corrupt_depth_readers() {
        // Every depth reader in the preamble reads the
        // span model, so a quoted closer inside an exact
        // token decrements nothing twice: the value
        // token, the comment strip, the brace-definition
        // close, and the expander's brace matching all
        // end the token at its real closer, never at
        // the quoted one truncating to a plausible
        // prefix.
        for (spec, key, expected) in [
            (
                "%define x 1\nName: %{?x:foo'}' bar}\n",
                "name",
                "foo'}' bar",
            ),
            (
                "%define x 1\nSource0: %{?x:foo'}' bar}\n",
                "SOURCE0",
                "foo'}' bar",
            ),
            (
                "%define x 1\nSummary: %{?x:foo'}' # bar}\n",
                "summary",
                "foo'}' # bar",
            ),
            (
                "%define x 1\n%define foo %{?x:bar'}' # baz}\nName: %{foo}\n",
                "name",
                "bar'}' # baz",
            ),
            (
                "%define x 1\n%{define:foo %{?x:bar'}'}}\nName: %{foo}\n",
                "name",
                "bar'}'",
            ),
        ] {
            assert_eq!(
                frozen(spec, MacroDuplicatePolicy::LastWins, key),
                FrozenTag::Value(expected.to_string()),
                "{spec:?}"
            );
        }
        let mut defs = HashMap::new();
        defs.insert("x".to_string(), Some("1".to_string()));
        assert_eq!(
            expand_spec_macros("%{?x:foo'}'}", &defs, false).as_deref(),
            Some("foo'}'")
        );
        assert_eq!(
            expand_spec_macros("%{?x:foo\"}\"}", &defs, false).as_deref(),
            Some("foo\"}\"")
        );
    }

    #[test]
    fn embedded_parametric_definitions_are_linear() {
        // Embedded parametric definitions whose closing
        // paren stands at the line end poison their name
        // without rescanning the suffix per opener, brace
        // and plain spellings alike; the definite tag on
        // the line before still reads.
        for spelling in ["%{define:foo( ", "%define foo( "] {
            let spec = format!("Version: 1\n# {})", spelling.repeat(32_000));
            let lines = spec_preamble_lines(&spec);
            let started = std::time::Instant::now();
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(defs.get("foo"), Some(&None), "{spelling}");
            assert_eq!(
                defs.get("version"),
                Some(&Some("1".to_string())),
                "{spelling}"
            );
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "embedded parametric {spelling} took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
        // The document opener reading stays exact: a
        // parametric definition whose list closes opens
        // its continuation, one whose list never closes
        // opens nothing.
        assert_eq!(
            frozen(
                "# %define foo( bar) \\\nVersion: 9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Ambiguous
        );
        assert_eq!(
            frozen(
                "# %define foo( bar \\\nVersion: 9\n",
                MacroDuplicatePolicy::LastWins,
                "version"
            ),
            FrozenTag::Value("9".to_string())
        );
    }

    #[test]
    fn embedded_directives_after_parametric_chain_poison_unknown_targets() {
        // A directive spelled after a long parametric
        // chain is still scanned: its unknown target
        // poisons instead of reading definite-absent in a
        // later snapshot expansion or bcond gate.
        let chain = "%{define:foo( ".repeat(2_000);
        let spec = format!("# {chain} %{{define:with_x 9}}\n%global foo 1%{{?with_x}}\n");
        let lines = spec_preamble_lines(&spec);
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("with_x"), Some(&None));
        assert_eq!(defs.get("foo"), Some(&None));
        assert_eq!(expand_spec_macros("1%{?with_x}", &defs, false), None);
        let spec = format!("# {chain} %{{define:_without_x 1}}\n%bcond_without x\n");
        let lines = spec_preamble_lines(&spec);
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("with_x"), Some(&None));
    }

    #[test]
    fn cheap_failed_spellings_do_not_over_poison() {
        // Cheap failed spellings charge only the bytes
        // they read: repeated invalid-name definitions and
        // failed macro tokens poison nothing definite.
        for spec in [
            format!("Version: 1\n# {}\n", "%{define:1} ".repeat(2_000)),
            format!("Version: 1\n%{{?x:{}}}\n", "%!:".repeat(2_000)),
        ] {
            let lines = spec_preamble_lines(&spec);
            let (defs, tag_values) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(
                defs.get("version"),
                Some(&Some("1".to_string())),
                "{spec:.60}"
            );
            assert_eq!(
                frozen_spec_tag(&lines, &tag_values, "version"),
                FrozenTag::Value("1".to_string()),
                "{spec:.60}"
            );
        }
    }

    #[test]
    fn expansion_budgets_fail_closed() {
        // Repeated references multiply past the byte budget,
        // and a doubling chain of empty leaves past the work
        // budget: both stay unresolved instead of allocating
        // or hanging.
        let leaf = "1".repeat(64);
        let spec = format!(
            "%define l0 {leaf}\n%define l1 %{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}\n%define l2 %{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}\n%define l3 %{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}\n%define l4 %{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}\nVersion: %{{l4}}\n"
        );
        assert_eq!(
            frozen(&spec, MacroDuplicatePolicy::LastWins, "version"),
            FrozenTag::Value("%{l4}".to_string())
        );
        let mut spec = String::from("%define a31 %{nil}\n");
        for level in (0..31).rev() {
            spec.push_str(&format!(
                "%define a{level} %{{a{}}}%{{a{}}}\n",
                level + 1,
                level + 1
            ));
        }
        let lines = spec_preamble_lines(&spec);
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(expand_spec_macros("1.0%{a0}", &defs, false), None);
    }

    #[test]
    fn expand_spec_macros_bounded_returns_unresolved_past_the_budget() {
        // The budget is checked before the buffer grows: an
        // expansion that fits exactly expands, one byte past
        // it returns the input unresolved, and growth through
        // a nested macro is bounded the same way.
        let mut defs = HashMap::new();
        defs.insert("a".to_string(), Some("12345678".to_string()));
        defs.insert("b".to_string(), Some("%{a}%{a}".to_string()));
        assert_eq!(
            expand_spec_macros_bounded("%{a}", &defs, false, 8),
            "12345678"
        );
        assert_eq!(expand_spec_macros_bounded("%{a}", &defs, false, 7), "%{a}");
        assert_eq!(
            expand_spec_macros_bounded("%{b}", &defs, false, 16),
            "1234567812345678"
        );
        assert_eq!(expand_spec_macros_bounded("%{b}", &defs, false, 15), "%{b}");
        // A literal past the budget is returned as written,
        // never truncated into a plausible value.
        assert_eq!(
            expand_spec_macros_bounded("123456789", &defs, false, 8),
            "123456789"
        );
    }

    #[test]
    fn expand_spec_macros_unclosed_brace_stays_literal() {
        // No closing brace: the opener stays literal, and a
        // plain macro or `%%` escape after it still reads as
        // written instead of the rest being copied blindly.
        let mut defs = HashMap::new();
        defs.insert("a".to_string(), Some("1".to_string()));
        assert_eq!(
            expand_spec_macros_bounded("%{unclosed %a", &defs, false, 1024),
            "%{unclosed 1"
        );
        assert_eq!(
            expand_spec_macros_bounded("%{unclosed %%{a}", &defs, false, 1024),
            "%{unclosed %{a}"
        );
        assert_eq!(
            expand_spec_macros_bounded("%{a} %{unclosed %{a", &defs, false, 1024),
            "1 %{unclosed %{a"
        );
        // A later opener can match when an earlier one does
        // not: the unclosed opener stays literal and the
        // closed one still expands.
        assert_eq!(
            expand_spec_macros_bounded("%{unclosed %{a}", &defs, false, 1024),
            "%{unclosed 1"
        );
    }

    #[test]
    fn expand_spec_macros_scanning_work_is_bounded() {
        // Repeated unclosed openers: each one searching the
        // whole remaining suffix for a closing brace is
        // quadratic in the input, and the output budget does
        // not bound that scanning; the brace matching is
        // computed once. Repeated references
        // to a definition rpm evaluates are the same shape:
        // the evaluable check scans the definition once, not
        // once per reference.
        let mut defs = HashMap::new();
        defs.insert("a".to_string(), Some(format!("{}%(", "x".repeat(400_000))));
        let unclosed = "%{".repeat(400_000);
        assert_eq!(
            expand_spec_macros_bounded(&unclosed, &defs, false, unclosed.len()),
            unclosed
        );
        let references = "%{a}".repeat(40_000);
        assert_eq!(
            expand_spec_macros_bounded(&references, &defs, false, references.len()),
            references
        );
        // The conditional bare form reads the same cached
        // verdict, not a fresh scan per reference.
        let conditional = "%{?a}".repeat(40_000);
        assert_eq!(
            expand_spec_macros_bounded(&conditional, &defs, false, conditional.len()),
            conditional
        );
        // Repeated unclosed openers inside the work budget:
        // searching the suffix from each opener is quadratic
        // in the input, and an unclosed opener charges no
        // macro use. The brace matching is one pass.
        let unclosed = "%{".repeat(60_000);
        assert_eq!(
            expand_spec_macros_bounded(&unclosed, &defs, false, unclosed.len()),
            unclosed
        );
    }
    #[test]
    fn embedded_undefine_and_bcond_glued_to_brace_poison() {
        for spec in [
            "Version: 1.0\n%{expand:%undefine version}\n",
            "%define foo 1\n%{expand:%undefine foo}\n",
        ] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            let key = if spec.contains("Version") {
                "version"
            } else {
                "foo"
            };
            assert_eq!(defs.get(key), Some(&None), "{spec}");
        }
        let lines = spec_preamble_lines("%bcond_with foo\n%{expand:%bcond_without foo}\n");
        let (defs, _tags) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("with_foo"), Some(&None));
    }

    #[test]
    fn duplicate_unguarded_tag_poisons_macro_and_slot() {
        let lines = spec_preamble_lines(
            "Version: 1.0\nVersion: 2.0\nSource0: foo-%{version}.tgz\n%global x %{version}\n",
        );
        let (defs, tag_values) =
            collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert_eq!(defs.get("version"), Some(&None));
        assert!(!tag_values.contains_key("version"));
        assert_ne!(
            tag_values.get("SOURCE0").map(String::as_str),
            Some("foo-1.0.tgz")
        );
        assert_eq!(defs.get("x"), Some(&None));
    }
    #[test]
    fn macro_numbered_and_embedded_version_case_poison() {
        let lines = spec_preamble_lines("Source0: a.tgz\n%undefine SOURCE0\nSource%{n}: b.tgz\n");
        let (_defs, tag_values) =
            collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
        assert!(!tag_values.contains_key("SOURCE0"));
        for spec in [
            "Version: 1.0\n%{expand:%undefine Version}\n%global x %{version}\n",
            "Version: 1.0\n%{expand:%define VERSION 9}\n%global x %{version}\n",
        ] {
            let lines = spec_preamble_lines(spec);
            let (defs, _tags) =
                collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
            assert_eq!(defs.get("version"), Some(&None), "{spec}");
            assert_eq!(defs.get("x"), Some(&None), "{spec}");
        }
    }
}
