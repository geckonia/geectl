//! The line-indexed spec document model: every line of a spec
//! classified by shape, with its 1-based line number, byte span,
//! enclosing section, conditional context, comment block, and
//! macro-continuation depth, plus the macro spans of the whole
//! text.
//!
//! This is the stable consumer surface over the scanner seam in
//! [`crate::spec`]: lint-shaped consumers (rpmcrab's `SpecCheck`)
//! read tags, numbered `Source:`/`Patch:` definitions, comment
//! blocks, and conditional guards with line numbers from here
//! instead of re-scanning lines, and scanner-shaped consumers
//! (buildcrab) classify sections and macro spans through the
//! same model the validator judges by, so the three cannot drift
//! apart on what a line is.
//!
//! Classification is by line *shape*, in context: a tag-shaped
//! line in `%description` prose or a script section is still
//! [`LineKind::Tag`], and [`SpecLine::section`] /
//! [`SpecLine::in_preamble`] say whether it stands where tags
//! live. The one semantic stop is `%changelog`: after it, lines
//! classify only as blank, comment, or body, because changelog
//! prose is not spec and a `Version:` or `%if` spelled there
//! must not leak into tag or conditional reads — the same stop
//! [`crate::spec::parse_spec`] reads by. Macro bodies are not
//! evaluated and conditions are not evaluated either: a line
//! inside a multiline macro span carries
//! [`SpecLine::macro_depth`] above zero, keeps its shape kind,
//! and mutates no section, conditional, changelog, or
//! comment-block state, so the top-level lines after the body
//! inherit the context from before it; a conditional frame
//! records the guard as written, never its truth.
//!
//! The literal macro grammar lives here too:
//! [`parse_macro_construct`] reads one `%` construct's
//! interior (name, conditional marker, argument span,
//! plain versus brace form, directive tail) for the
//! plausible shapes and refuses constructed or exotic
//! interiors as [`MacroConstructKind::Unsupported`],
//! without evaluating anything; definition and `%dnl`
//! backslash continuations classify as
//! [`LineKind::Continuation`] carrying their opener, so a
//! consumer's taint or refusal policy judges typed
//! shapes instead of re-deriving the grammar. Whether a
//! construct expands to nothing, and what that makes of
//! a glued `%dnl`, is expansion judgement and stays in
//! the consumer: the literal model does not consume a
//! continuation whose standing depends on it.
//!
//! The single-line readers [`parse_tag_line`] and
//! [`parse_directive_line`] parse one line into the same
//! [`TagLine`] / [`DirectiveLine`] types the document carries,
//! for a consumer judging a line where it stands without the
//! whole document; [`crate::spec`] re-exports both readers and
//! both types, so the two paths name one model, never two.
use crate::spec::{
    ConditionalKind, MacroClosers, ParserDirectiveKind, ScanStep, ScannerState, SectionKind,
    TagNumber, conditional_branch, conditional_opener, consume_macro_number, is_rpm_whitespace,
    macro_definition_name,
};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::ops::Range;
use std::sync::Arc;

/// Which opener a macro span opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MacroKind {
    /// `%{...}`.
    Brace,
    /// `%(...)`.
    Paren,
}

impl MacroKind {
    /// The opener as written: `"%{"` or `"%("`.
    pub fn opener(self) -> &'static str {
        match self {
            MacroKind::Brace => "%{",
            MacroKind::Paren => "%(",
        }
    }
}

/// One `%{...}` / `%(...)` macro span in a text.
///
/// The span contract, shared with every scan in this crate
/// through the one closer-stack model:
///
/// - Only the brace and paren forms are spans. A bare `%name`
///   macro is not a span, `%%` is a literal percent and opens
///   nothing, and a backslash escapes the next character in and
///   out of a span, so `\%{name}` opens nothing and `\}` inside
///   a span closes nothing.
/// - Spans nest: a `%{`/`%(` inside a span is its own span,
///   recorded with a greater [`MacroSpan::depth`], and the
///   result is sorted by start offset. Plain delimiters follow
///   the ancestor rule: a plain `{`/`(` inside a macro counts
///   against the nearest enclosing macro frame of its type, so
///   `%{?with_x:%(echo {)foo}%{P:0}}` is one outer span, not a
///   span ending at the `}` after `foo`.
/// - A quote inside a span follows the one quote judgement
///   every scan in this crate shares: a balanced quote is
///   inert, so `%{expand:echo '}'}` and `%{expand:echo '{'}`
///   end at their final closer, while a quote pair straddling
///   the closer or never closing on the line is plain macro
///   text and the span ends at the quoted closer
///   (`%{expand:echo '} ; echo '`). Text outside a span
///   carries no shell or comment state: the spans of a whole
///   document are raw textual spans — a macro spelled in a
///   comment or in `%changelog` prose is recorded like any
///   other, and the line model ([`SpecLine::kind`],
///   [`SpecLine::section`], [`SpecLine::macro_depth`]) is what
///   tells a consumer it is not live spec text.
/// - An unterminated span runs to the end of the text with
///   [`MacroSpan::closed`] false: fail-closed and visible,
///   never silently dropped or truncated at a guessed closer.
/// - A span whose boundary was read under the scanner's
///   exotic fallback — quote simulation past its work budget
///   judging later quote pairs inert, or another exotic
///   construct inside the span — carries
///   [`MacroSpan::exact`] false: `span` and `closed` are the
///   fallback reading (the span only reads longer), never an
///   exact boundary a consumer may judge by. Every span open
///   when the fallback starts, every span opened later on
///   that line, and every span opened inside an inexact span
///   on a later line is inexact; the uncertainty persists
///   across the newline and to the end of the text, where a
///   per-line scanner renewal would otherwise discard it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacroSpan {
    /// Byte range of the whole span, opener through closer
    /// (or through the end of the text when unterminated).
    pub span: Range<usize>,
    /// The opener form.
    pub kind: MacroKind,
    /// Nesting depth: 0 for a top-level span, one more than
    /// the enclosing span for a nested one.
    pub depth: usize,
    /// Whether the span's closer stands in the text.
    pub closed: bool,
    /// Whether `span` and `closed` are the exact boundary:
    /// false when the boundary was read under the exotic
    /// fallback (see the type contract), so a consumer that
    /// judges by the boundary must fail closed instead of
    /// reading the fallback end as exact.
    pub exact: bool,
}

impl MacroSpan {
    /// The span's text in `source`, the text it was scanned
    /// from.
    pub fn text<'a>(&self, source: &'a str) -> &'a str {
        &source[self.span.clone()]
    }
}

/// The conditional marker on a macro invocation:
/// `%?name` / `%{?name:value}` expands only when the
/// macro is defined, `%!?name` / `%?!name` (and the
/// brace spellings) only when it is not. The marker is
/// recorded, never evaluated: whether the name is
/// defined is the consumer's state, not the grammar's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MacroConditional {
    /// `?`: expand when defined.
    IfDefined,
    /// `!?` or `?!`: expand when not defined.
    IfUndefined,
}

/// How a brace invocation's argument is separated from
/// its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MacroArgumentSeparator {
    /// `%{name:argument}`: the argument is everything
    /// after the colon, as written.
    Colon,
    /// `%{name argument}`: rpm whitespace separates, and
    /// the argument is the remainder with that whitespace
    /// trimmed. A definition keyword (`define`, `global`,
    /// `undefine`, `load`) or `include` takes no
    /// whitespace form here, so that shape is
    /// [`MacroConstructKind::Unsupported`], never an
    /// invocation with an argument.
    Whitespace,
}

/// The argument of a brace macro invocation, as written:
/// never expanded, split, or judged here. Splitting it
/// into options and positionals needs the invoked
/// macro's definition, so that reading stays with the
/// consumer that holds the definition.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacroArgument<'a> {
    /// The argument text as written (leading separator
    /// whitespace trimmed for the whitespace form).
    pub text: &'a str,
    /// Byte range of `text` in the parsed text.
    pub span: Range<usize>,
    /// The separator that introduced it.
    pub separator: MacroArgumentSeparator,
}

/// What one `%` construct is, by its literal interior.
/// The plausible shapes are typed exact; a constructed
/// name (`%{{name}}`), an exotic tail (`%{foo-bar}`), a
/// whitespace-form definition keyword, an unconditional
/// brace `%include` (bare or carrying an argument), or a
/// brace span read under the exotic fallback is
/// [`MacroConstructKind::Unsupported`] — refused as a
/// shape, never guessed at, so a consumer judging by
/// the interior fails closed on it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacroConstructKind<'a> {
    /// `%%`: a literal percent.
    Escaped,
    /// `%(...)`: a shell construct. Its interior is
    /// shell text, not a macro invocation, and is not
    /// modelled beyond the span boundary.
    Shell,
    /// `%[...]`: an expression construct, bracket-counted
    /// to its closer; the expression is not modelled.
    Expression,
    /// `%name`, optionally conditional (`%?name`,
    /// `%!?name`): the plain invocation form. What
    /// follows the name is the construct's
    /// [`MacroConstruct::tail`] — the directive tail
    /// split a line reader judges by.
    Plain {
        /// The macro name as written.
        name: &'a str,
        /// Byte range of the name in the parsed text.
        name_span: Range<usize>,
        /// The conditional marker, when one stands.
        conditional: Option<MacroConditional>,
    },
    /// `%{name}`, `%{name:argument}`, `%{name argument}`,
    /// and the conditional forms.
    Brace {
        /// The macro name as written.
        name: &'a str,
        /// Byte range of the name in the parsed text.
        name_span: Range<usize>,
        /// The conditional marker, when one stands.
        conditional: Option<MacroConditional>,
        /// The argument, when a separator stands.
        argument: Option<MacroArgument<'a>>,
    },
    /// A brace parameter reference: `%{1}`, `%{*}`,
    /// `%{#}`, `%{-a}`, `%{-a*}`, a literal-space-suffix
    /// spelling (`%{-a foo}`, `%{?-a foo}` — rpm drops
    /// the suffix, so no value stands), or a conditional
    /// option form (`%{?-a:value}` and its negations)
    /// carrying the value as written. Which invocation
    /// state it expands from is the consumer's
    /// judgement.
    Parameter {
        /// The conditional option value as written, when
        /// the form carries one after a colon.
        value: Option<&'a str>,
        /// Byte range of `value` in the parsed text.
        value_span: Option<Range<usize>>,
    },
    /// A constructed or exotic interior this model does
    /// not type: the span boundary stands, the interior
    /// is refused.
    Unsupported,
    /// A `%` forming no construct (`%1`, `%-`, a trailing
    /// `%`): literal text or a plain parameter spelling
    /// the consumer judges in context.
    Other,
}

/// One `%` construct in a text, interior typed by
/// [`MacroConstructKind`]. Build one with
/// [`parse_macro_construct`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacroConstruct<'a> {
    /// Byte range of the whole construct in the parsed
    /// text, opener through closer (through the end of
    /// the text when unterminated).
    pub span: Range<usize>,
    /// The text after the construct: for a plain
    /// directive-shaped construct, the directive tail
    /// (`%package -n foo` rests at ` -n foo`).
    pub tail: &'a str,
    /// Whether the construct's closer stands in the text.
    /// Plain, escaped, and other forms are always closed.
    /// A brace construct read under the exotic fallback
    /// ([`MacroConstruct::exact`] false) reads unclosed
    /// even when the fallback span closes: its boundary
    /// is the fallback reading, refused whole, and no
    /// consumer may judge by it.
    pub closed: bool,
    /// Whether `span` is the exact boundary: false when a
    /// brace or shell span was read under the exotic
    /// fallback (see [`MacroSpan::exact`]), so a consumer
    /// judging by the boundary fails closed.
    pub exact: bool,
    /// The typed interior.
    pub kind: MacroConstructKind<'a>,
}

impl<'a> MacroConstruct<'a> {
    /// The invoked macro name, for the plain and brace
    /// invocation forms.
    pub fn name(&self) -> Option<&'a str> {
        match &self.kind {
            MacroConstructKind::Plain { name, .. } | MacroConstructKind::Brace { name, .. } => {
                Some(name)
            }
            _ => None,
        }
    }

    /// The conditional marker, for the invocation forms
    /// carrying one.
    pub fn conditional(&self) -> Option<MacroConditional> {
        match &self.kind {
            MacroConstructKind::Plain { conditional, .. }
            | MacroConstructKind::Brace { conditional, .. } => *conditional,
            _ => None,
        }
    }

    /// The brace argument, when one stands.
    pub fn argument(&self) -> Option<&MacroArgument<'a>> {
        match &self.kind {
            MacroConstructKind::Brace { argument, .. } => argument.as_ref(),
            _ => None,
        }
    }
}

/// The conditional marker at the start of `rest`, and the
/// text after it: `?` is [`MacroConditional::IfDefined`],
/// `!?` and `?!` are [`MacroConditional::IfUndefined`].
fn conditional_marker(rest: &str) -> (Option<MacroConditional>, &str) {
    if let Some(after) = rest.strip_prefix("!?").or_else(|| rest.strip_prefix("?!")) {
        (Some(MacroConditional::IfUndefined), after)
    } else if let Some(after) = rest.strip_prefix('?') {
        (Some(MacroConditional::IfDefined), after)
    } else {
        (None, rest)
    }
}

/// The maximal macro-name run at the start of `rest` and
/// the text after it, when the run is a macro name (an
/// ASCII letter or `_`, then ASCII letters, digits, or
/// `_`).
fn macro_name_run(rest: &str) -> Option<(&str, &str)> {
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        .then_some((name, tail))
}

/// Parse the `%` construct at byte offset `start` in
/// `text`, interior typed under the
/// [`MacroConstructKind`] contract. `None` when no `%`
/// stands at `start` (out of bounds, not a char
/// boundary, or another character): the caller chose the
/// position, and a construct is never guessed from
/// neighbouring text. A backslash-escaped `\%` at
/// `start` still parses as the construct spelled there;
/// whether the escape makes it literal is the caller's
/// context, exactly as a span spelled in a comment is
/// recorded raw by [`macro_spans`].
pub fn parse_macro_construct(text: &str, start: usize) -> Option<MacroConstruct<'_>> {
    parse_macro_construct_shared(text, start, None)
}

/// [`parse_macro_construct`] under a caller-shared
/// quote-simulation budget, for a walk over adjacent
/// constructs on one line: see
/// [`first_macro_span_with_budget`].
pub fn parse_macro_construct_with_budget<'a>(
    text: &'a str,
    start: usize,
    budget: &mut usize,
) -> Option<MacroConstruct<'a>> {
    parse_macro_construct_shared(text, start, Some(budget))
}

fn parse_macro_construct_shared<'a>(
    text: &'a str,
    start: usize,
    budget: Option<&mut usize>,
) -> Option<MacroConstruct<'a>> {
    if text.get(start..)?.as_bytes().first() != Some(&b'%') {
        return None;
    }
    let construct = |end: usize, closed: bool, exact: bool, kind| MacroConstruct {
        span: start..end,
        tail: &text[end..],
        closed,
        exact,
        kind,
    };
    let other = |end: usize| construct(end, true, true, MacroConstructKind::Other);
    let Some(&next) = text.as_bytes().get(start + 1) else {
        return Some(other(start + 1));
    };
    Some(match next {
        b'-' => other(start + 2),
        b'%' => construct(start + 2, true, true, MacroConstructKind::Escaped),
        b'(' => {
            let span = first_span(&text[start..], budget)
                .0
                .expect("a %( opener is a span");
            construct(
                start + span.span.end,
                span.closed,
                span.exact,
                MacroConstructKind::Shell,
            )
        }
        b'[' => {
            // The expression form keeps plain bracket
            // counting: the model spans only the brace and
            // paren forms, and an expression interior is
            // not judged here.
            let bytes = text.as_bytes();
            let mut depth = 0usize;
            let mut index = start + 1;
            while index < bytes.len() {
                match bytes[index] {
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            index += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            construct(index, depth == 0, true, MacroConstructKind::Expression)
        }
        b'{' => {
            let span = first_span(&text[start..], budget)
                .0
                .expect("a %{ opener is a span");
            let end = start + span.span.end;
            if !span.exact {
                // The fallback boundary is not an exact
                // interior: refused, unclosed, visible.
                return Some(construct(
                    end,
                    false,
                    false,
                    MacroConstructKind::Unsupported,
                ));
            }
            let inner_end = if span.closed { end - 1 } else { end };
            let inner = &text[start + 2..inner_end];
            // Brace parameter references are not
            // constructed names: they expand by the
            // invocation state.
            if let Some(parameter) = brace_parameter(inner, start + 2, span.closed) {
                return Some(construct(end, span.closed, true, parameter));
            }
            let (conditional, rest) = conditional_marker(inner);
            let Some((name, tail)) = macro_name_run(rest) else {
                return Some(construct(
                    end,
                    span.closed,
                    true,
                    MacroConstructKind::Unsupported,
                ));
            };
            let name_at = inner_end - rest.len();
            let argument = if conditional.is_none() && name == "include" {
                // An unconditional brace `%include` is an
                // unknown tag in rpm, literal text bare or
                // with either separator, never an
                // invocation. The conditional form is the
                // generic conditional value form and
                // stands below.
                return Some(construct(
                    end,
                    span.closed,
                    true,
                    MacroConstructKind::Unsupported,
                ));
            } else if tail.is_empty() {
                None
            } else if let Some(argument) = tail.strip_prefix(':') {
                let at = inner_end - argument.len();
                Some(MacroArgument {
                    text: argument,
                    span: at..inner_end,
                    separator: MacroArgumentSeparator::Colon,
                })
            } else if tail.starts_with(is_rpm_whitespace)
                && !matches!(name, "define" | "global" | "undefine" | "load")
            {
                // Only a colon separates a brace definition
                // argument in rpm; a space form is an
                // unknown tag, not a definition.
                let argument = tail.trim_start_matches(is_rpm_whitespace);
                let at = inner_end - argument.len();
                Some(MacroArgument {
                    text: argument,
                    span: at..inner_end,
                    separator: MacroArgumentSeparator::Whitespace,
                })
            } else {
                return Some(construct(
                    end,
                    span.closed,
                    true,
                    MacroConstructKind::Unsupported,
                ));
            };
            construct(
                end,
                span.closed,
                true,
                MacroConstructKind::Brace {
                    name,
                    name_span: name_at..name_at + name.len(),
                    conditional,
                    argument,
                },
            )
        }
        _ => {
            let rest = &text[start + 1..];
            let (conditional, rest) = conditional_marker(rest);
            match macro_name_run(rest) {
                Some((name, _)) => {
                    let name_at = text.len() - rest.len();
                    let end = name_at + name.len();
                    construct(
                        end,
                        true,
                        true,
                        MacroConstructKind::Plain {
                            name,
                            name_span: name_at..end,
                            conditional,
                        },
                    )
                }
                None => other(start + 1),
            }
        }
    })
}

/// The parameter-reference reading of a brace interior,
/// when it is one: `%{1}`, `%{*}`, `%{#}`, `%{-a}`,
/// `%{-a*}`, a literal-space-suffix spelling of an
/// option form (`%{-a foo}`, `%{?-a foo}` — rpm drops
/// the suffix, so it records no value), or a conditional
/// option form (`%{?-a:value}`, `%{!-a:value}`, and the
/// negated spellings) whose suffix is empty, a colon
/// value, or a literal-space-led dropped suffix. A tab
/// suffix is no parameter form: rpm expands it empty
/// even with the option present, so typing it as the
/// parameter would claim an expansion it does not
/// make. Every other suffix is no parameter form here
/// and falls through to the invocation reading, which
/// refuses it unsupported. A parameter form needs its
/// closer, bare and conditional alike: an unclosed
/// interior is incomplete (`%{1` may yet be `%{10}`),
/// refused by the invocation reading instead of judged
/// as one. `inner_at` is the byte offset of `inner` in
/// the parsed text.
fn brace_parameter<'a>(
    inner: &'a str,
    inner_at: usize,
    closed: bool,
) -> Option<MacroConstructKind<'a>> {
    if !closed {
        return None;
    }
    let bare = MacroConstructKind::Parameter {
        value: None,
        value_span: None,
    };
    if matches!(inner, "*" | "#") || (inner.len() == 1 && inner.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some(bare);
    }
    if let Some(rest) = inner.strip_prefix('-') {
        let mut chars = rest.chars();
        if chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && (matches!(chars.as_str(), "" | "*") || chars.as_str().starts_with(' '))
        {
            return Some(bare);
        }
    }
    let rest = inner
        .strip_prefix("!?")
        .or_else(|| inner.strip_prefix("?!"))
        .or_else(|| inner.strip_prefix('?'))
        .or_else(|| inner.strip_prefix('!'))?;
    let rest = rest.strip_prefix('-')?;
    let option = rest.chars().next().filter(|c| c.is_ascii_alphabetic())?;
    let suffix = &rest[option.len_utf8()..];
    if !(suffix.is_empty() || suffix.starts_with(':') || suffix.starts_with(' ')) {
        return None;
    }
    let value = suffix.strip_prefix(':');
    Some(MacroConstructKind::Parameter {
        value,
        value_span: value.map(|value| {
            let at = inner_at + inner.len() - value.len();
            at..at + value.len()
        }),
    })
}

/// Every macro span in `text`, under the [`MacroSpan`]
/// contract, sorted by start offset.
pub fn macro_spans(text: &str) -> Vec<MacroSpan> {
    scan_macro_spans(text, false, None).0
}

/// Every span in `text` under a caller-shared
/// quote-simulation budget, with the quote-decision
/// work the scan spent, for a caller charging that
/// work against its own scan budget: the whole-text
/// form of [`first_macro_span_budgeted`].
pub(crate) fn macro_spans_budgeted(text: &str, budget: &mut usize) -> (Vec<MacroSpan>, usize) {
    scan_macro_spans(text, false, Some(budget))
}

/// The first span in `text`, under a caller-shared
/// quote-simulation budget when one stands, with the
/// quote-decision work the scan spent.
fn first_span(text: &str, budget: Option<&mut usize>) -> (Option<MacroSpan>, usize) {
    let (spans, work) = scan_macro_spans(text, true, budget);
    (spans.into_iter().next(), work)
}

/// The first macro span in `text` under the [`MacroSpan`]
/// contract — the span [`macro_spans`] would sort first —
/// scanning only as far as that span's closer. Taking
/// `macro_spans(rest).next()` per macro instead rescans the
/// whole remaining suffix per macro, quadratic in adjacent
/// references. A consumer walking adjacent macros one at
/// a time (expanding or wildcarding each) shares one
/// quote-simulation budget over the walk through
/// [`first_macro_span_with_budget`]: a quoted closer's
/// simulation budget otherwise resets per span and
/// rescans the quote-bearing suffix per span. An
/// unterminated first span runs to the end of the text
/// with [`MacroSpan::closed`] false, as in
/// [`macro_spans`]; a first span read under the exotic
/// fallback carries [`MacroSpan::exact`] false, as in
/// [`macro_spans`].
pub fn first_macro_span(text: &str) -> Option<MacroSpan> {
    first_span(text, None).0
}

/// [`first_macro_span`] under a quote-simulation budget
/// the caller shares over a walk of adjacent spans:
/// initialise `budget` once from the walked text's
/// length (`8 * len + 4096`, the budget a whole-line
/// scan sizes for itself) and pass the same budget to
/// every span in the walk. Each span's quote simulation
/// draws the budget down instead of resetting it and
/// rescanning the remaining suffix to size a fresh one,
/// so the walk's simulation work stays linear in the
/// text; a span whose simulation the shared budget
/// cannot cover reads inexact
/// ([`MacroSpan::exact`] false), the same fail-closed
/// fallback a whole-line scan reports past its budget.
pub fn first_macro_span_with_budget(text: &str, budget: &mut usize) -> Option<MacroSpan> {
    first_span(text, Some(budget)).0
}

/// [`first_macro_span_with_budget`] with the
/// quote-decision work the scan spent, for a caller
/// charging that work against its own scan budget.
pub(crate) fn first_macro_span_budgeted(
    text: &str,
    budget: &mut usize,
) -> (Option<MacroSpan>, usize) {
    first_span(text, Some(budget))
}

fn scan_macro_spans(
    text: &str,
    first_only: bool,
    mut budget: Option<&mut usize>,
) -> (Vec<MacroSpan>, usize) {
    // Drive the shared scanner state line by line, the way
    // the validator's macro-body scan does: the quote
    // judgement is line-scoped, shell frames inside a body
    // keep it open, and frames carried across a line
    // boundary are body state. Outside a span the scanner
    // is macro-text blind, so comment and changelog spans
    // are recorded raw.
    //
    // Uncertainty propagates with the spans, never with the
    // per-line scanner: when the scanner flags an exotic
    // construct (quote simulation past its budget judging
    // later pairs inert, or kin), every span open at that
    // point and every span opened later on the line is
    // inexact, and a span opened inside an inexact span on
    // a later line is inexact too — renewing the scanner at
    // the newline resets its budget and its exotic flag,
    // but the open spans keep the taint to their closer or
    // the end of the text. The taint is an epoch compared
    // at close, not a mark walked over the open stack per
    // line, so deep nesting over many tainted lines stays
    // linear.
    struct OpenSpan {
        span: MacroSpan,
        taint_epoch: u64,
    }
    let mut open: Vec<OpenSpan> = Vec::new();
    let mut spans: Vec<MacroSpan> = Vec::new();
    let mut taint_epoch = 0u64;
    let mut line_tainted = false;
    let mut inexact_open = 0usize;
    // Single lazy pass, scanner renewed per line: splitting
    // the text into lines first scans to end-of-line per
    // call, which makes a first-span walk over adjacent
    // macros on one line quadratic. The quote judgement
    // bounds its own suffix reads at the line end.
    let mut scanner = ScannerState::document(MacroClosers::default());
    if let Some(budget) = budget.as_deref() {
        scanner.seed_quote_sim_budget(*budget);
    }
    let mut sim_work = 0usize;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if c == '\n' {
            // A shared budget carries over the line
            // boundary instead of resetting per line: it
            // bounds the whole walk, not one line of it.
            sim_work = sim_work.saturating_add(scanner.quote_sim_work());
            let remaining = scanner.quote_sim_budget_remaining();
            scanner = ScannerState::document(scanner.into_closers());
            if budget.is_some() {
                scanner.seed_quote_sim_budget(remaining.unwrap_or(0));
            }
            line_tainted = false;
            continue;
        }
        let next = chars.peek().map(|(_, next)| *next);
        let before = scanner.macro_frame_count();
        match scanner.step(c, &text[at + c.len_utf8()..], next) {
            ScanStep::MacroOpen | ScanStep::PlainMacroOpen => {
                let opener = next.expect("macro opener");
                let exact = !line_tainted && inexact_open == 0;
                if !exact {
                    inexact_open += 1;
                }
                open.push(OpenSpan {
                    span: MacroSpan {
                        span: at..at,
                        kind: if opener == '{' {
                            MacroKind::Brace
                        } else {
                            MacroKind::Paren
                        },
                        depth: open.len(),
                        closed: false,
                        exact,
                    },
                    taint_epoch,
                });
                chars.next();
            }
            ScanStep::ShellOpen(_) | ScanStep::EscapedPercent => {
                chars.next();
            }
            _ => {}
        }
        if scanner.exotic_construct() && !line_tainted {
            // The fallback starts here: every open span's
            // boundary is now read under it, and the rest of
            // the line's spans open under it too.
            line_tainted = true;
            taint_epoch += 1;
            inexact_open = open.len();
        }
        // A delimiter that popped macro frames closes
        // those spans here; shell frames popped along
        // the way were never spans.
        let after = scanner.macro_frame_count();
        for _ in after..before {
            let open_span = open.pop().expect("a popped frame has an open span");
            let mut span = open_span.span;
            span.exact = span.exact && open_span.taint_epoch == taint_epoch;
            if !span.exact {
                inexact_open -= 1;
            }
            span.span.end = at + c.len_utf8();
            span.closed = true;
            spans.push(span);
        }
        // The first span is complete once the stack it
        // opened empties; nothing past its closer can
        // change it, so a first-span scan stops here
        // instead of walking the remaining suffix.
        if first_only && !spans.is_empty() && open.is_empty() {
            spans.sort_by(|a, b| {
                a.span
                    .start
                    .cmp(&b.span.start)
                    .then(b.span.end.cmp(&a.span.end))
            });
            spans.truncate(1);
            if let Some(budget) = budget.as_mut() {
                **budget = scanner.quote_sim_budget_remaining().unwrap_or(0);
            }
            return (spans, sim_work.saturating_add(scanner.quote_sim_work()));
        }
    }
    // Unterminated spans run to the end of the text, visibly
    // unclosed, carrying any taint they opened or met.
    for open_span in open {
        let mut span = open_span.span;
        span.exact = span.exact && open_span.taint_epoch == taint_epoch;
        span.span.end = text.len();
        spans.push(span);
    }
    spans.sort_by(|a, b| {
        a.span
            .start
            .cmp(&b.span.start)
            .then(b.span.end.cmp(&a.span.end))
    });
    if let Some(budget) = budget.as_mut() {
        **budget = scanner.quote_sim_budget_remaining().unwrap_or(0);
    }
    (spans, sim_work.saturating_add(scanner.quote_sim_work()))
}

/// A tag-shaped line: `Name: value`, `Source0: file`,
/// `Patch%{n}: file`, `Requires(post): dep`. The name is as
/// written (tag names are case-insensitive; compare with
/// [`TagLine::name_is`]), the number is the [`TagNumber`]
/// shape after it, and the value is the trimmed remainder
/// after the colon, macros and any trailing comment left as
/// written — a lint reads the raw remainder here, where
/// [`crate::spec::parse_spec`] reads its judged value.
///
/// The grammar is the one every tag reader in this crate
/// shares: an ASCII-letter name, an optional attached number
/// (digits or a macro expansion), an optional `(qualifier)`
/// after the number — never before it (`Requires(post)0:` is
/// refused, like rpm) — with optional whitespace before the
/// qualifier (`Requires (post):`) and before the colon. The
/// qualifier is the text inside the parens as written, empty
/// included (`Requires():` is `Some("")`): present, and for
/// the consumer to judge.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TagLine<'a> {
    /// The tag name as written, without number or qualifier:
    /// ASCII letters only.
    pub name: &'a str,
    /// Byte range of the name in the document (in the line
    /// itself for [`parse_tag_line`]).
    pub name_span: Range<usize>,
    /// The number shape after the name: bare, digits, or a
    /// macro expansion whose number cannot be judged here.
    pub number: TagNumber<'a>,
    /// The parenthesised qualifier as written inside the
    /// parens (`Requires(post,pre):` is `Some("post,pre")`,
    /// `Summary(fr):` is `Some("fr")`), when one stands after
    /// the name and number, whitespace before it included.
    pub qualifier: Option<&'a str>,
    /// The trimmed remainder after the tag colon.
    pub value: &'a str,
    /// Byte range of the value in the document (in the line
    /// itself for [`parse_tag_line`]); empty at the end of
    /// the trimmed line when the tag carries no value.
    pub value_span: Range<usize>,
    /// Bytes of leading whitespace before the tag name. A
    /// consumer whose reference grammar anchors tags at
    /// column zero checks this instead of re-anchoring with
    /// a regex.
    pub indent: usize,
    /// Whether whitespace stands between the tag (name,
    /// number and qualifier) and the colon (`Name : foo`).
    /// rpm accepts the spelling; a consumer preserving a
    /// reference grammar that does not can refuse it on
    /// this flag.
    pub whitespace_before_colon: bool,
    /// Whether whitespace stands between the tag (name and
    /// number) and its qualifier (`Requires (post): foo`).
    /// rpm accepts the spelling, and
    /// [`crate::spec::parse_spec`] records the `Requires`
    /// form; a consumer preserving a reference grammar that
    /// does not can refuse it on this flag. Always `false`
    /// when the line carries no qualifier.
    pub whitespace_before_qualifier: bool,
}

impl TagLine<'_> {
    /// Whether this tag is `name`, case-insensitively: the
    /// one comparison every tag reader here makes.
    pub fn name_is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Whether this tag is `name`, case-insensitively; the
    /// short form of [`TagLine::name_is`].
    pub fn is(&self, name: &str) -> bool {
        self.name_is(name)
    }
}

/// A section directive line: `%package -n foo`, `%prep`,
/// `%files`. The kind is the exact case-insensitive
/// classification of the token as written.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SectionLine<'a> {
    /// The section the directive opens.
    pub kind: SectionKind,
    /// The directive token as written (`%Package` stays
    /// spelled that way).
    pub token: &'a str,
    /// Byte range of the token in the document.
    pub token_span: Range<usize>,
    /// The trimmed remainder after the token.
    pub args: &'a str,
}

/// A conditional directive line: `%ifarch x86_64`, `%else`,
/// `%endif`. The expression is as written, never evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConditionalLine<'a> {
    /// Which conditional directive stands here.
    pub kind: ConditionalKind,
    /// The directive token as written.
    pub token: &'a str,
    /// Byte range of the token in the document.
    pub token_span: Range<usize>,
    /// The trimmed remainder after the token: the condition
    /// for an opener or `%elif` form, empty for `%else` /
    /// `%endif` in a well-formed spec.
    pub expression: &'a str,
}

/// A parser directive line rpm evaluates before section
/// parsing: `%define`, `%global`, `%bcond_with`, `%include`,
/// `%dnl`, and kin.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParserLine<'a> {
    /// Which parser directive stands here.
    pub kind: ParserDirectiveKind,
    /// The directive token as written.
    pub token: &'a str,
    /// Byte range of the token in the document.
    pub token_span: Range<usize>,
    /// The trimmed remainder after the token.
    pub args: &'a str,
}

/// Any other `%name` directive line: `%setup`, `%patch0`,
/// `%autosetup`, `%make_build`. A line opening with a macro
/// expansion (`%{name}.patch`, a `%sourcelist` entry) is
/// [`LineKind::Body`], not a directive. A conditional or
/// parser spelling rpm rejects (`%IF`, `%DEFINE`, `%GLOBAL`)
/// is a directive here, never a conditional or parser line:
/// those classifications are exact-case (see
/// [`crate::spec::ConditionalKind`]).
///
/// [`parse_directive_line`] reads the same type from one
/// line, under the stricter bare-`%word` grammar there: the
/// document also classifies digit- and hyphen-carrying
/// tokens (`%patch0`, `%files-foo`, `%define2`) as
/// directives in context, where the single-line reader
/// refuses them. A parenthesised or dotted token
/// (`%attr(...)`, `%if(0)`, `%files.foo`) is
/// [`LineKind::Body`] in the document and refused by the
/// single-line reader alike.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirectiveLine<'a> {
    /// The directive name without the `%`, as written
    /// (`package`, `ifarch`, `define`, `patch0`).
    pub name: &'a str,
    /// The directive token as written, `%` included: the
    /// form [`crate::spec::is_spec_section_directive`],
    /// [`crate::spec::is_conditional_directive`] and
    /// [`crate::spec::is_parser_directive`] judge.
    pub token: &'a str,
    /// Byte range of the token in the document (in the line
    /// itself for [`parse_directive_line`]).
    pub token_span: Range<usize>,
    /// The text after the directive token, as written:
    /// empty, or starting with the whitespace that ended
    /// the token (`%package -n foo` rests at ` -n foo`).
    pub rest: &'a str,
    /// The trimmed remainder after the token.
    pub args: &'a str,
    /// Bytes of leading whitespace before the `%`.
    pub indent: usize,
}

impl DirectiveLine<'_> {
    /// Whether this directive opens a spec section (see
    /// [`crate::spec::is_spec_section_directive`]).
    pub fn is_section(&self) -> bool {
        crate::spec::is_spec_section_directive(self.token)
    }

    /// The canonical lowercase section this directive opens
    /// (see [`crate::spec::spec_section_name`]), or `None`
    /// when it opens none. The `name` field keeps the
    /// spelling as written (`DESCRIPTION`); compare this,
    /// not `name`, for the section identity.
    pub fn section_name(&self) -> Option<&'static str> {
        crate::spec::spec_section_name(self.token)
    }

    /// Whether this directive token is a lexical
    /// conditional candidate (see
    /// [`crate::spec::is_conditional_directive`]),
    /// exact-case like rpm. This is spelling only, not an
    /// active guard: `%ifup` answers true here, yet in a
    /// scriptlet the document model reads it as shell text
    /// ([`LineKind::Directive`]). Context-sensitive readers
    /// judge [`LineKind::Conditional`] on the parsed
    /// document, never this predicate alone.
    pub fn is_conditional(&self) -> bool {
        crate::spec::is_conditional_directive(self.token)
    }

    /// Whether this directive is a parser directive (see
    /// [`crate::spec::is_parser_directive`]), exact-case
    /// like rpm.
    pub fn is_parser(&self) -> bool {
        crate::spec::is_parser_directive(self.token)
    }
}

/// A comment line: optional indentation, then `#`. The text
/// is the trimmed line as written, `#` included.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommentLine<'a> {
    /// The trimmed comment line as written.
    pub text: &'a str,
}

/// What opened a backslash continuation: a macro
/// definition, whose body chains its continuation lines,
/// or a consuming `%dnl`, which consumes exactly one.
/// The opener is judged at its own offset: one spelled
/// after a multiline span's closer on the same line
/// stands top-level and grants, one a counted span
/// still covers grants nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContinuationKind {
    /// A plain `%define`/`%global` definition, at the
    /// line start, in a comment, or mid-text: the
    /// continuation lines are its body and chain while
    /// each ends with an odd run of backslashes.
    Definition,
    /// A consuming `%dnl` — reached mid-text, in a
    /// comment, or indented: exactly one continuation
    /// line is inert text, however it ends. A column-0
    /// `%dnl` consumes nothing, and a `%dnl` glued to a
    /// preceding construct — a multiline span's closer
    /// on its line included — consumes only if that
    /// construct expands to text, which the literal
    /// model does not judge: it records no continuation
    /// there and the consumer's expansion policy refuses
    /// or consumes on its own judgement.
    Dnl,
}

/// One backslash-continuation line's standing: the line
/// that opened the continuation, what opened it, and
/// whether the chain continues past this line when it
/// ends with an odd run of backslashes (a definition
/// body chains; a consumed `%dnl` line never does).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LineContinuation {
    /// The 1-based line number of the opener.
    pub opener_line: usize,
    /// What opened the continuation.
    pub kind: ContinuationKind,
    /// Whether a trailing odd backslash run on this line
    /// continues the chain to the next line.
    pub chains: bool,
}

/// What one line of a spec is, by shape. See the module docs
/// for the shape-in-context rule and the `%changelog` stop.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LineKind<'a> {
    /// Empty or whitespace only.
    Blank,
    /// A `#` comment line.
    Comment(CommentLine<'a>),
    /// A tag-shaped line; [`SpecLine::in_preamble`] says
    /// whether it stands where tags live.
    Tag(TagLine<'a>),
    /// A section directive, classified exactly and
    /// case-insensitively.
    Section(SectionLine<'a>),
    /// A conditional directive; the line's
    /// [`SpecLine::conditionals`] snapshot is the context
    /// including this directive's own effect.
    Conditional(ConditionalLine<'a>),
    /// A parser directive (`%define`, `%include`, `%dnl`, …).
    ParserDirective(ParserLine<'a>),
    /// Any other `%name` directive (`%setup`, `%patch0`, …).
    Directive(DirectiveLine<'a>),
    /// Anything else: prose, script, list entries, macro
    /// expansions, and every non-blank, non-comment line
    /// after `%changelog`.
    Body,
    /// A backslash continuation of a definition or a
    /// consuming `%dnl`: the opener's body or inert text,
    /// whatever its shape, mutating no section,
    /// conditional, changelog, or comment-block state and
    /// inheriting the opener's context snapshot. See
    /// [`ContinuationKind`] for the opener shapes.
    Continuation(LineContinuation),
}

/// The section a line stands in: the most recent section
/// directive at or before it. `None` on a [`SpecLine`] is the
/// initial preamble, before any section directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SectionContext {
    /// The section kind.
    pub kind: SectionKind,
    /// The 1-based line number of the directive that opened
    /// it.
    pub line: usize,
}

/// One open conditional block in a line's context: the opener
/// as written and the branch currently in effect. The
/// condition is recorded, never evaluated — a consumer checks
/// a guarded line as if the condition held (fail-closed) and
/// names the guard from here.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConditionalFrame<'a> {
    /// The opener kind (`%if`, `%ifarch`, …); a
    /// macro-defined opener (`%ifpython2`) carries
    /// [`ConditionalKind::If`], named by
    /// [`ConditionalFrame::opener_token`].
    pub kind: ConditionalKind,
    /// The opener token as written (`%ifarch`,
    /// `%if0%{?fedora}`, `%ifpython2`): the guard's name
    /// for a consumer naming why a line stands guarded.
    pub opener_token: &'a str,
    /// The 1-based line number of the opener.
    pub line: usize,
    /// The opener's expression as written.
    pub expression: &'a str,
    /// The branch in effect: the opener itself, or the
    /// `%elif`/`%else` form that last replaced it.
    pub branch_kind: ConditionalKind,
    /// The branch directive token as written
    /// (`%elif0%{?fedora}`), or the opener token while
    /// the opener branch stands.
    pub branch_token: &'a str,
    /// The 1-based line number of the branch directive.
    pub branch_line: usize,
    /// The branch directive's expression as written.
    pub branch_expression: &'a str,
}

/// The conditional blocks in effect for one line: a shared
/// parent-linked chain, outermost frame first when read
/// through [`ConditionalContext::iter`] or indexing. Taking
/// the per-line snapshot is O(1) — the chain is shared with
/// neighbouring lines, never copied — so a document of
/// deeply nested `%if` lines retains one frame per opener,
/// not one copy of the whole stack per line. A branch
/// directive (`%else`/`%elif`) replaces only the innermost
/// frame; snapshots taken before it keep the branch they
/// saw.
#[derive(Clone)]
pub struct ConditionalContext<'a> {
    head: Option<Arc<ConditionalNode<'a>>>,
    outermost: Option<ConditionalFrame<'a>>,
}

struct ConditionalNode<'a> {
    frame: ConditionalFrame<'a>,
    parent: Option<Arc<ConditionalNode<'a>>>,
    depth: usize,
}

// Dropping a deep chain must not recurse one stack frame
// per nesting level.
impl Drop for ConditionalNode<'_> {
    fn drop(&mut self) {
        let mut parent = self.parent.take();
        while let Some(node) = parent {
            match Arc::try_unwrap(node) {
                Ok(mut node) => parent = node.parent.take(),
                Err(_) => break,
            }
        }
    }
}

impl<'a> ConditionalContext<'a> {
    fn empty() -> Self {
        ConditionalContext {
            head: None,
            outermost: None,
        }
    }

    fn push(&self, frame: ConditionalFrame<'a>) -> Self {
        ConditionalContext {
            outermost: self.outermost.clone().or_else(|| Some(frame.clone())),
            head: Some(Arc::new(ConditionalNode {
                frame,
                depth: self.len() + 1,
                parent: self.head.clone(),
            })),
        }
    }

    /// Replace the innermost frame (a branch directive
    /// updating the branch in effect); the parent chain is
    /// shared with the snapshot this replaces.
    fn replace_innermost(&self, frame: ConditionalFrame<'a>) -> Self {
        match &self.head {
            Some(head) => ConditionalContext {
                outermost: if head.depth == 1 {
                    Some(frame.clone())
                } else {
                    self.outermost.clone()
                },
                head: Some(Arc::new(ConditionalNode {
                    frame,
                    depth: head.depth,
                    parent: head.parent.clone(),
                })),
            },
            None => self.clone(),
        }
    }

    fn pop(&self) -> Self {
        let head = self.head.as_ref().and_then(|head| head.parent.clone());
        ConditionalContext {
            outermost: if head.is_some() {
                self.outermost.clone()
            } else {
                None
            },
            head,
        }
    }

    fn innermost(&self) -> Option<&ConditionalFrame<'a>> {
        self.head.as_ref().map(|head| &head.frame)
    }

    /// The innermost frame, when a block guards the line.
    pub fn last(&self) -> Option<&ConditionalFrame<'a>> {
        self.innermost()
    }

    /// The outermost frame, when a block guards the line.
    pub fn first(&self) -> Option<&ConditionalFrame<'a>> {
        self.outermost.as_ref()
    }

    /// How many conditional blocks guard the line.
    pub fn len(&self) -> usize {
        self.head.as_ref().map_or(0, |head| head.depth)
    }

    /// Whether no conditional block guards the line.
    pub fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    /// The frame at `index`, outermost first, when it
    /// stands in the context. Walks the chain, so an
    /// index loop over a deep context is quadratic; read
    /// [`ConditionalContext::iter`] for every frame.
    pub fn get(&self, index: usize) -> Option<&ConditionalFrame<'a>> {
        let mut node = self.head.as_deref()?;
        if index >= node.depth {
            return None;
        }
        for _ in index + 1..node.depth {
            node = node.parent.as_deref()?;
        }
        Some(&node.frame)
    }

    /// Every frame, outermost first.
    pub fn iter(&self) -> impl Iterator<Item = &ConditionalFrame<'a>> {
        let mut frames: Vec<&ConditionalFrame<'a>> = Vec::with_capacity(self.len());
        let mut node = self.head.as_deref();
        while let Some(current) = node {
            frames.push(&current.frame);
            node = current.parent.as_deref();
        }
        frames.reverse();
        frames.into_iter()
    }
}

impl std::fmt::Debug for ConditionalContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl PartialEq for ConditionalContext<'_> {
    fn eq(&self, other: &Self) -> bool {
        // Walk both chains innermost-first: no allocation,
        // and document equality stays linear in frames.
        if self.len() != other.len() {
            return false;
        }
        let mut left = self.head.as_ref();
        let mut right = other.head.as_ref();
        while let (Some(a), Some(b)) = (left, right) {
            // A shared chain tail is equal by identity:
            // comparing every line snapshot of one document
            // stays linear, not depth-squared.
            if Arc::ptr_eq(a, b) {
                return true;
            }
            if a.frame != b.frame {
                return false;
            }
            left = a.parent.as_ref();
            right = b.parent.as_ref();
        }
        true
    }
}

impl Eq for ConditionalContext<'_> {}

impl<'a> std::ops::Index<usize> for ConditionalContext<'a> {
    type Output = ConditionalFrame<'a>;

    fn index(&self, index: usize) -> &ConditionalFrame<'a> {
        self.get(index)
            .unwrap_or_else(|| panic!("conditional index {index} out of range"))
    }
}

/// A run of consecutive comment lines — `#` lines and
/// `%dnl` lines alike, the macro-safe comment spelling
/// included: the block a lint attaches to the tag or
/// section below it. A blank line breaks a block, and a
/// comment-shaped line inside a macro body joins none.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommentBlock {
    /// The 1-based line number of the first comment line.
    pub first_line: usize,
    /// The 1-based line number of the last comment line.
    pub last_line: usize,
    /// Byte range from the start of the first line to the
    /// end of the last line's content.
    pub span: Range<usize>,
}

/// Invalid conditional structure on one line, made visible
/// the way an unclosed block is: a lint consumer judges
/// conditional balance from the stable context instead of
/// re-scanning directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConditionalIssue {
    /// An `%else`/`%elif`/`%endif` with no open block.
    Unmatched,
    /// A second `%else` in one block; the branch stays the
    /// first `%else`.
    DuplicateElse,
    /// An `%elif` form after the block's `%else`; the
    /// branch stays the `%else`.
    ElifAfterElse,
}

/// One classified line of a spec document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpecLine<'a> {
    /// The 1-based line number.
    pub number: usize,
    /// Byte range of the line's content in the document,
    /// line terminator excluded (`\n` and a preceding `\r`
    /// alike).
    pub span: Range<usize>,
    /// The line's content as written, terminator excluded.
    pub text: &'a str,
    /// What the line is, by shape.
    pub kind: LineKind<'a>,
    /// The section the line stands in; a top-level section
    /// directive line stands in the section it opens, a
    /// section-shaped line inside a macro body stands in
    /// the section around the body, and `None` is the
    /// initial preamble.
    pub section: Option<SectionContext>,
    /// The conditional blocks in effect for this line,
    /// outermost first, including this line's own effect: an
    /// opener line carries its new frame, an `%else`/`%elif`
    /// line carries the updated branch, and an `%endif` line
    /// carries the frame it closes (the next line does not).
    /// An unmatched `%else`/`%elif`/`%endif` carries no frame
    /// for itself; [`SpecLine::conditional_issue`] names
    /// that and the duplicate-`%else` shapes explicitly. A
    /// conditional-shaped line inside a macro body carries
    /// the context around the body, unchanged.
    pub conditionals: ConditionalContext<'a>,
    /// Invalid conditional structure on this line, when the
    /// line is a top-level conditional directive that does
    /// not fit the open blocks. Macro-body and changelog
    /// lines are not judged and carry `None`.
    pub conditional_issue: Option<ConditionalIssue>,
    /// The index of this line's comment block in
    /// [`SpecDocument::comment_blocks`], for `#` and `%dnl`
    /// comment lines outside a macro body.
    pub comment_block: Option<usize>,
    /// How many macro spans opened on earlier lines still
    /// cover this line's start: above zero, the line is a
    /// macro-body continuation, not a top-level tag or
    /// directive, whatever its shape, and it mutates no
    /// section, conditional, changelog, or comment-block
    /// state. Spans opening in a `#`/`%dnl` comment, on
    /// a line a consuming `%dnl` swallows, or at or
    /// after the top-level `%changelog` do not count; a
    /// span opening in a definition body counts, where
    /// a `#` or `%dnl` spelling is body text, not a
    /// comment or discard.
    pub macro_depth: usize,
    /// Whether this line is a backslash continuation of a
    /// definition or a consuming `%dnl` (see
    /// [`ContinuationKind`]): its [`SpecLine::kind`] is
    /// [`LineKind::Continuation`] carrying the opener, it
    /// is not a top-level tag or directive whatever its
    /// shape, and it mutates no section, conditional,
    /// changelog, or comment-block state. Consumers
    /// judging lines by kind skip continued lines exactly
    /// as they skip macro-body lines.
    pub continued: bool,
    /// Whether this line's context — [`SpecLine::macro_depth`],
    /// [`SpecLine::section`], [`SpecLine::conditionals`],
    /// [`SpecLine::comment_block`], and the `%changelog` stop
    /// behind [`SpecLine::kind`] — is exact. False from the
    /// first line an inexact counted span covers to the end
    /// of the document: the fallback boundary may have
    /// swallowed or released lines the exact boundary would
    /// not, so the context after it is the fallback reading,
    /// never a fact a consumer may judge by. A consumer
    /// reading tags, definitions, or guards stops or fails
    /// closed at the first inexact line.
    pub context_exact: bool,
}

impl<'a> SpecLine<'a> {
    /// Whether the line stands where tags live: the initial
    /// preamble or a `%package` preamble.
    pub fn in_preamble(&self) -> bool {
        matches!(
            self.section,
            None | Some(SectionContext {
                kind: SectionKind::Package,
                ..
            })
        )
    }

    /// The tag on this line, when it is tag-shaped.
    pub fn tag(&self) -> Option<&TagLine<'a>> {
        match &self.kind {
            LineKind::Tag(tag) => Some(tag),
            _ => None,
        }
    }

    /// The continuation standing of this line, when it
    /// is a definition or `%dnl` continuation line.
    pub fn continuation(&self) -> Option<LineContinuation> {
        match self.kind {
            LineKind::Continuation(continuation) => Some(continuation),
            _ => None,
        }
    }

    /// How many conditional blocks guard this line.
    pub fn conditional_depth(&self) -> usize {
        self.conditionals.len()
    }
}

/// A whole spec text, classified line by line. Build one
/// with [`parse_document`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpecDocument<'a> {
    /// The document text as given.
    pub text: &'a str,
    /// Every line, in order. A trailing newline ends the
    /// last line; it does not add an empty one.
    pub lines: Vec<SpecLine<'a>>,
    /// Every comment block, in order; a comment line's
    /// [`SpecLine::comment_block`] indexes into this.
    pub comment_blocks: Vec<CommentBlock>,
    /// Every macro span in the text, raw, under the
    /// [`MacroSpan`] contract.
    pub macro_spans: Vec<MacroSpan>,
    /// Conditional blocks still open at the end of the
    /// document: unclosed guards, fail-closed and visible.
    pub unclosed_conditionals: Vec<ConditionalFrame<'a>>,
}

impl<'a> SpecDocument<'a> {
    /// The line with 1-based `number`, when it stands in the
    /// document.
    pub fn line(&self, number: usize) -> Option<&SpecLine<'a>> {
        number.checked_sub(1).and_then(|at| self.lines.get(at))
    }

    /// Every tag-shaped line with its tag, in order, in
    /// whatever section it stands; filter on
    /// [`SpecLine::in_preamble`] and
    /// [`SpecLine::macro_depth`] `== 0` for the tags rpm
    /// reads.
    pub fn tags(&self) -> impl Iterator<Item = (&SpecLine<'a>, &TagLine<'a>)> {
        self.lines
            .iter()
            .filter_map(|line| line.tag().map(|tag| (line, tag)))
    }

    /// Every definition line of the numbered tag `name`
    /// (`"Source"`, `"Patch"`), bare, numbered, and
    /// macro-numbered alike, in order and in whatever
    /// section it stands. A qualifier-carrying tag
    /// (`Patch(post):`) is no definition — rpm reads no
    /// qualifier there — and a definition-shaped line
    /// inside a macro body is body text, so neither is
    /// yielded, and neither is a definition-shaped line
    /// whose context is inexact
    /// ([`SpecLine::context_exact`] false): its top-level
    /// standing is the fallback reading, so it is not
    /// presented as a definition a consumer may judge by.
    /// The tag's [`TagLine::value`] is the full
    /// remainder; the judged first-token file value is
    /// [`crate::spec::numbered_tag_definition`] over the
    /// line's text, and on top-level exact lines the two
    /// agree on which lines are definitions. Filter on
    /// [`SpecLine::in_preamble`] for the definitions rpm
    /// reads.
    pub fn numbered_tags(&self, name: &str) -> impl Iterator<Item = (&SpecLine<'a>, &TagLine<'a>)> {
        self.tags().filter(move |(line, tag)| {
            line.macro_depth == 0
                && !line.continued
                && line.context_exact
                && tag.qualifier.is_none()
                && tag.is(name)
        })
    }

    /// The `%changelog` section as literal text, when a
    /// top-level `%changelog` directive stands in the
    /// document. A `%changelog` spelled inside a macro
    /// body is body text and opens no section. See
    /// [`ChangelogSection`] for the span guarantee and the
    /// hazard split: the model names hazards, the consumer
    /// refuses by its own policy.
    pub fn changelog(&self) -> Option<ChangelogSection<'_>> {
        // Candidate by token, not line kind: a continued
        // `%changelog` spelling is definition body text
        // and opens no section, judged on the document's
        // own continuation standing.
        let (index, line, directive) =
            self.lines.iter().enumerate().find_map(|(index, line)| {
                if line.macro_depth > 0 || line.continued {
                    return None;
                }
                let (token, args) = first_token(line.text)?;
                if SectionKind::classify(token) != Some(SectionKind::Changelog) {
                    return None;
                }
                let indent = line.text.len() - line.text.trim_start().len();
                let token_at = line.span.start + indent;
                Some((
                    index,
                    line,
                    SectionLine {
                        kind: SectionKind::Changelog,
                        token,
                        token_span: token_at..token_at + token.len(),
                        args,
                    },
                ))
            })?;
        let mut hazards = Vec::new();
        if line.conditional_depth() > 0 {
            hazards.push(ChangelogHazard::Guarded {
                depth: line.conditional_depth(),
            });
        }
        if !directive.args.is_empty() {
            hazards.push(ChangelogHazard::Arguments);
        }
        if !line.context_exact {
            hazards.push(ChangelogHazard::InexactContext);
        }
        for before in &self.lines[..index] {
            if before.conditional_issue.is_some() {
                hazards.push(ChangelogHazard::ConditionalIssue {
                    line: before.number,
                });
            }
        }
        for body_line in &self.lines[index + 1..] {
            let trimmed = body_line.text.trim_start();
            // Any `%`-initial line whose leading `%` run
            // is odd: `%word`, `%{...}`, `%?name`,
            // `%!?name`, `%[expr]`, `%%%define`, and kin
            // can all expand or direct; an even run is
            // literal percents.
            let percents = trimmed.len() - trimmed.trim_start_matches('%').len();
            let shaped = percents % 2 == 1;
            if shaped {
                hazards.push(ChangelogHazard::DirectiveInBody {
                    line: body_line.number,
                });
            }
        }
        if !self.unclosed_conditionals.is_empty() {
            hazards.push(ChangelogHazard::UnclosedConditional);
        }
        let mut body_start = line.span.end;
        let rest = &self.text[body_start..];
        if let Some(stripped) = rest.strip_prefix("\r\n") {
            body_start = self.text.len() - stripped.len();
        } else if rest.starts_with('\n') {
            body_start += 1;
        }
        Some(ChangelogSection {
            directive_line: line.number,
            directive,
            body: body_start..self.text.len(),
            body_text: &self.text[body_start..],
            hazards,
        })
    }
}

/// One reason a [`ChangelogSection`] is not a plain literal
/// span a consumer may replace or judge as-is. The model
/// names the hazard; refusing (or not) is the consumer's
/// policy — a stamping consumer refuses every hazard, a
/// read-only consumer may still read the body text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangelogHazard {
    /// The directive stands inside conditional blocks, so
    /// whether the section exists at all is conditional.
    Guarded {
        /// How many conditional blocks guard the directive.
        depth: usize,
    },
    /// The directive carries arguments (`%changelog foo`),
    /// which rpm does not define for this section.
    Arguments,
    /// The directive line's context is the exotic-fallback
    /// reading ([`SpecLine::context_exact`] false), so its
    /// top-level standing is not exact.
    InexactContext,
    /// A directive- or macro-shaped line inside the body:
    /// a section, conditional, parser directive, unknown
    /// `%word`, or a line opening with a macro expansion.
    /// The document model reads it as changelog prose, but
    /// rpm may read it as spec — a real section after the
    /// changelog, a `%define` side effect, generated text —
    /// so the body span to end of document is not a literal
    /// replacement boundary while one stands.
    DirectiveInBody {
        /// The 1-based line number of the shaped line.
        line: usize,
    },
    /// Invalid conditional structure before the directive
    /// (unmatched `%endif`, duplicate `%else`, `%elif`
    /// after `%else`): the guard structure the section
    /// stands in is not well-formed.
    ConditionalIssue {
        /// The 1-based line number of the invalid directive.
        line: usize,
    },
    /// Conditional blocks are still open at the end of the
    /// document, so the section's guard structure never
    /// closes.
    UnclosedConditional,
}

/// The `%changelog` section as literal text: the directive
/// line, the body span after it to the end of the document,
/// and every [`ChangelogHazard`] that keeps the span from
/// being a plain literal boundary. This is the shared
/// literal layer under consumers that judge `.changes`
/// text or stamp a replacement section: the model
/// guarantees the span and names the hazards, the consumer
/// owns the refusal policy on top. A section with no
/// hazards ([`ChangelogSection::is_literal`]) is exactly
/// the text after an unguarded, argument-free, exact
/// `%changelog` directive with no directive-shaped line in
/// it, so replacing that span cannot swallow a section or
/// conditional the model can see. Generation and macro
/// side effects — an `%include` or expansion elsewhere or
/// inside the body text introducing a section or defining
/// a macro — stay the consumer's hazard scan, never
/// silently covered here.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChangelogSection<'a> {
    /// The 1-based line number of the directive.
    pub directive_line: usize,
    /// The directive as written.
    pub directive: SectionLine<'a>,
    /// Byte range of the body: after the directive line's
    /// terminator, to the end of the document.
    pub body: Range<usize>,
    /// The body text as written.
    pub body_text: &'a str,
    /// Every hazard on the span: directive hazards first,
    /// then conditional-structure and body hazards in
    /// line order, unclosed last.
    pub hazards: Vec<ChangelogHazard>,
}

impl ChangelogSection<'_> {
    /// Whether the body is a plain literal span: no
    /// hazards, so a consumer may judge or replace it
    /// as-is.
    pub fn is_literal(&self) -> bool {
        self.hazards.is_empty()
    }
}

/// Whether a physical line continues on the next: an odd
/// run of trailing backslashes at the exact end of the
/// line. A backslash before trailing whitespace or a CR
/// continues nothing, and an even run is escaped. The
/// physical line carries its CR, unlike the content
/// range a [`SpecLine`] records.
fn line_continues(physical: &str) -> bool {
    let backslashes = physical.len() - physical.trim_end_matches('\\').len();
    backslashes % 2 == 1
}

/// One candidate opener on a line, by literal shape
/// alone: `at` is its byte offset in the line, where
/// the standing pass judges whether a counted span
/// covers it and, for a `%dnl`, what kind it stands as.
/// The scan judges no kind itself: text a counted span
/// covers on the line would otherwise decide it.
pub(crate) struct LineOpener {
    pub(crate) at: usize,
    pub(crate) definition: bool,
}

enum LineOpenerKind {
    /// A plain definition: continuation lines chain.
    Definition,
    /// A consuming `%dnl`: exactly one continuation
    /// line, and the text from the opener on this line
    /// is inert.
    Dnl,
    /// A column-0 `%dnl`: no continuation, but the text
    /// from the opener on this line is inert.
    DiscardOnly,
    /// A `%dnl` glued to a preceding construct or a
    /// multiline span's closer, with no literal text in
    /// its top-level segment: it consumes only when that
    /// construct expands to text, expansion judgement
    /// the literal model refuses, so a standing one
    /// records no opener and decides the line — the next
    /// line stands live and the consumer's policy judges
    /// the uncertainty.
    GluedDnl,
}

/// Scan one line's top-level constructs for every plain
/// definition or `%dnl` candidate, in offset order. A
/// definition nested inside a construct argument does
/// not reach the physical line end and is no candidate;
/// conditional (`%?define`) and backslash-escaped
/// (`\%define`) spellings are none either. Which
/// candidate decides the line, and what kind a `%dnl`
/// candidate stands as, is the standing pass's
/// judgement at each candidate's offset: a covered
/// candidate is inert body text and the scan's next
/// candidate may stand after the closer, while the
/// first standing candidate decides — a definition
/// reached first makes a later `%dnl` body text, a
/// `%dnl` reached first discards the rest of the line,
/// definition spellings included.
pub(crate) fn scan_line_openers(line: &str) -> Vec<LineOpener> {
    let trimmed = line.trim_start_matches(is_rpm_whitespace);
    let indent = line.len() - trimmed.len();
    // The last `)` on the line, computed once: a
    // parametric definition candidate counts exactly
    // when a closing paren stands after its `(`, which
    // the last one decides without rescanning the
    // suffix to a distant closer per candidate.
    let last_close_paren = trimmed.rfind(')');
    // One quote-simulation budget over every construct
    // on the line: a quoted closer in each otherwise
    // resets the budget per construct and rescans the
    // remaining suffix for its line end, quadratic on a
    // comment or tag value carrying a quoted-closer
    // chain.
    let mut budget = trimmed.len().saturating_mul(8).saturating_add(4096);
    let mut openers = Vec::new();
    let mut index = 0;
    while index < trimmed.len() {
        let c = trimmed[index..].chars().next().expect("index in bounds");
        if c == '\\' {
            // An escaped character is literal text: `\%`
            // opens no construct, `\\%define` does.
            index += 1;
            if index < trimmed.len() {
                index += trimmed[index..].chars().next().expect("index").len_utf8();
            }
            continue;
        }
        if c != '%' {
            index += c.len_utf8();
            continue;
        }
        let Some(construct) = parse_macro_construct_with_budget(trimmed, index, &mut budget) else {
            break;
        };
        if let MacroConstructKind::Plain {
            name,
            conditional: None,
            ..
        } = &construct.kind
        {
            match *name {
                "define" | "global"
                    if macro_definition_name(
                        &trimmed[index..],
                        last_close_paren.and_then(|close| close.checked_sub(index)),
                    )
                    .is_some() =>
                {
                    openers.push(LineOpener {
                        at: indent + index,
                        definition: true,
                    });
                }
                "dnl" => openers.push(LineOpener {
                    at: indent + index,
                    definition: false,
                }),
                _ => {}
            }
        }
        index = construct.span.end.max(index + 1);
    }
    openers
}

/// Judge a standing `%dnl` candidate's kind from its
/// top-level segment: the line text from the end of the
/// last counted span that opened before the line — the
/// line start when none did — to the candidate. Literal
/// text in the segment (mid-text, a comment spelling,
/// indentation, an escaped percent, text before a
/// same-line construct) makes it consuming; a segment
/// of constructs alone, or empty past a closer, is
/// glued and expansion-dependent; an empty segment at
/// the line start is the column-0 discard. Text a
/// counted span covers judges nothing.
fn dnl_opener_kind(segment: &str, at_line_start: bool) -> LineOpenerKind {
    if segment.is_empty() {
        return if at_line_start {
            LineOpenerKind::DiscardOnly
        } else {
            LineOpenerKind::GluedDnl
        };
    }
    let mut index = 0;
    // One shared quote-simulation budget over the
    // segment's constructs, as in `scan_line_openers`.
    let mut budget = segment.len().saturating_mul(8).saturating_add(4096);
    while index < segment.len() {
        let c = segment[index..].chars().next().expect("index in bounds");
        if c != '%' {
            // Literal text, an escape included: the
            // `%dnl` is reached mid-text.
            return LineOpenerKind::Dnl;
        }
        let Some(construct) = parse_macro_construct_with_budget(segment, index, &mut budget) else {
            break;
        };
        if let MacroConstructKind::Escaped = construct.kind {
            return LineOpenerKind::Dnl;
        }
        index = construct.span.end.max(index + 1);
    }
    LineOpenerKind::GluedDnl
}

/// Classify every line of `text` into a [`SpecDocument`].
pub fn parse_document(text: &str) -> SpecDocument<'_> {
    let spans = macro_spans(text);
    // Raw line ranges first: content without terminator, so
    // comment/changelog span exclusion and macro depth read
    // the same ranges the lines carry.
    let mut raw: Vec<Range<usize>> = Vec::new();
    let mut start = 0;
    for (at, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            let mut end = at;
            if end > start && text.as_bytes()[end - 1] == b'\r' {
                end -= 1;
            }
            raw.push(start..end);
            start = at + 1;
        }
    }
    if start < text.len() {
        raw.push(start..text.len());
    }

    // Physical lines carry a trailing CR the content
    // ranges strip: a backslash before that CR continues
    // nothing, so continuation judgement reads these.
    let physical: Vec<&str> = raw
        .iter()
        .map(|range| {
            let end = if text[range.end..].starts_with("\r\n") {
                range.end + 1
            } else {
                range.end
            };
            &text[range.start..end]
        })
        .collect();
    let contents: Vec<&str> = raw
        .iter()
        .map(|range| &text[range.start..range.end])
        .collect();
    // One left-to-right standing pass, every judgement
    // keyed at its own offset: continuation standing,
    // macro depth, context exactness, the `%changelog`
    // stop, the comment and `%dnl`-discard suppressors,
    // and each span's counted standing are one
    // judgement, because each feeds the next. The pass
    // walks each line's events in offset order — the
    // `#` of a comment line, the `%changelog` token,
    // each definition/`%dnl` candidate, and each span
    // opening on the line — against the counted spans
    // still covering that offset, so a spelling after a
    // multiline span's closer stands where a line-start
    // reading would refuse it, and a spelling a counted
    // span still covers (before the closer, or after an
    // inner closer the outer span covers) is inert body
    // text that decides nothing: the next candidate
    // after the closer may still stand. A standing
    // `%dnl` candidate's kind is judged from its
    // top-level segment — the line text since the last
    // counted span that opened before the line released
    // it — never from text that span covers, so one
    // glued to the closer is expansion-dependent while
    // literal text after the closer, or before a
    // same-line construct, consumes. A span opening
    // under a standing comment or discard tail, on a
    // line a consuming `%dnl` swallows, or at or after
    // the top-level `%changelog` is raw text, not a
    // macro body covering later lines, while a span
    // opening in a definition body counts — a `#` or
    // `%dnl` spelling there is body text, not a comment
    // or discard, and a multiline macro there covers
    // the lines after the chain ends. A guarded opener
    // consumes regardless of branch truth, which the
    // model never evaluates. Counted span ends ride a
    // min-heap popped as the event offset advances, so
    // covering at any offset is the heap's size and the
    // cost stays linearithmic in spans; from the first
    // line an inexact counted span covers, the context
    // is the fallback reading and stays inexact to the
    // end of the document, because lines the fallback
    // swallowed or released may have mutated state the
    // exact boundary would not. `macro_depth` alone is
    // the line-start reading its contract states: the
    // line-kind classification below keys on it exactly,
    // because a section, conditional, tag, or comment
    // token stands at the line's indent and a closer
    // before it would start the token instead.
    let mut continuations: Vec<Option<LineContinuation>> = Vec::with_capacity(raw.len());
    let mut depths: Vec<usize> = Vec::with_capacity(raw.len());
    let mut context_exact: Vec<bool> = Vec::with_capacity(raw.len());
    let mut pending_continuation: Option<LineContinuation> = None;
    let mut in_changelog = false;
    let mut active_ends: BinaryHeap<Reverse<(usize, usize)>> = BinaryHeap::new();
    let mut inexact_ends: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    let mut tainted = false;
    // Spans arrive sorted by start, so the spans opening
    // on each line are swept once, in line order.
    let mut span_index = 0;
    for (index, range) in raw.iter().enumerate() {
        while active_ends
            .peek()
            .is_some_and(|Reverse((end, _))| *end <= range.start)
        {
            active_ends.pop();
        }
        while inexact_ends
            .peek()
            .is_some_and(|Reverse(end)| *end <= range.start)
        {
            inexact_ends.pop();
        }
        depths.push(active_ends.len());
        tainted = tainted || !inexact_ends.is_empty();
        context_exact.push(!tainted);
        let continuation = pending_continuation.take();
        continuations.push(continuation);
        let line_text = contents[index];
        let in_changelog_before = in_changelog;
        let dnl_swallowed = continuation.is_some_and(|c| c.kind == ContinuationKind::Dnl);
        let trimmed = line_text.trim_start();
        let indent = line_text.len() - trimmed.len();
        let mut comment_at = trimmed.starts_with('#').then_some(range.start + indent);
        let mut changelog_at = first_token(line_text).and_then(|(token, _)| {
            (SectionKind::classify(token) == Some(SectionKind::Changelog))
                .then_some(range.start + indent)
        });
        // Candidates stand only where a fresh opener can
        // take effect: no continuation carries the line
        // and no earlier changelog stands. The
        // `%changelog` directive line itself still grants
        // — its own opener is judged before the stop.
        let mut candidates = if continuation.is_none()
            && !in_changelog_before
            && (line_text.contains("define")
                || line_text.contains("global")
                || line_text.contains("dnl"))
        {
            scan_line_openers(line_text).into_iter().peekable()
        } else {
            Vec::new().into_iter().peekable()
        };
        // The top-level segment a standing `%dnl` is
        // judged from starts at the line start and
        // resets at each counted span release below.
        let mut segment_start = range.start;
        let mut comment_standing = false;
        let mut discard_standing = false;
        let mut opens_changelog = false;
        let mut opener_decided = false;
        let mut grant: Option<ContinuationKind> = None;
        loop {
            let span_at = spans
                .get(span_index)
                .filter(|span| index + 1 == raw.len() || span.span.start < raw[index + 1].start)
                .map(|span| span.span.start);
            let candidate_at = candidates
                .peek()
                .map(|candidate| range.start + candidate.at);
            // The next event offset; a suppressor,
            // candidate, or changelog token at a span's
            // offset is judged before the span.
            let Some(at) = [comment_at, changelog_at, candidate_at, span_at]
                .into_iter()
                .flatten()
                .min()
            else {
                break;
            };
            while active_ends
                .peek()
                .is_some_and(|Reverse((end, _))| *end <= at)
            {
                let Reverse((end, start)) = active_ends.pop().expect("peeked");
                // A counted span that opened before the
                // line releases the top-level segment at
                // its end; a same-line span does not, so
                // literal text before it still judges a
                // glued `%dnl` consuming.
                if start < range.start && end > segment_start {
                    segment_start = end;
                }
            }
            while inexact_ends.peek().is_some_and(|Reverse(end)| *end <= at) {
                inexact_ends.pop();
            }
            let covering = active_ends.len();
            if comment_at == Some(at) {
                comment_at = None;
                comment_standing = continuation.is_none() && !in_changelog_before && covering == 0;
                continue;
            }
            if changelog_at == Some(at) {
                changelog_at = None;
                opens_changelog = continuation.is_none() && !in_changelog_before && covering == 0;
                continue;
            }
            if candidate_at == Some(at) {
                let candidate = candidates.next().expect("candidate peeked");
                if opener_decided || covering > 0 {
                    continue;
                }
                opener_decided = true;
                let kind = if candidate.definition {
                    LineOpenerKind::Definition
                } else {
                    dnl_opener_kind(&text[segment_start..at], segment_start == range.start)
                };
                match kind {
                    LineOpenerKind::Definition => {
                        if line_continues(physical[index]) {
                            grant = Some(ContinuationKind::Definition);
                        }
                    }
                    LineOpenerKind::Dnl => {
                        discard_standing = true;
                        if line_continues(physical[index]) {
                            grant = Some(ContinuationKind::Dnl);
                        }
                    }
                    LineOpenerKind::DiscardOnly => discard_standing = true,
                    LineOpenerKind::GluedDnl => {}
                }
                continue;
            }
            let span = &spans[span_index];
            let counted = !in_changelog_before
                && !opens_changelog
                && !comment_standing
                && !discard_standing
                && !dnl_swallowed;
            if counted {
                active_ends.push(Reverse((span.span.end, span.span.start)));
                if !span.exact {
                    inexact_ends.push(Reverse(span.span.end));
                }
            }
            span_index += 1;
        }
        if opens_changelog {
            in_changelog = true;
        }
        // The next line's continuation standing: a
        // definition chain carries while each line ends
        // with an odd backslash run, a consumed `%dnl`
        // line never chains, and a fresh grant is the
        // standing candidate's, judged at its offset
        // above.
        pending_continuation = match continuation {
            Some(continuation) if continuation.chains && line_continues(physical[index]) => {
                Some(continuation)
            }
            Some(_) => None,
            None => grant.map(|kind| LineContinuation {
                opener_line: index + 1,
                kind,
                chains: kind == ContinuationKind::Definition,
            }),
        };
    }

    let mut lines: Vec<SpecLine<'_>> = Vec::with_capacity(raw.len());
    let mut comment_blocks: Vec<CommentBlock> = Vec::new();
    let mut section: Option<SectionContext> = None;
    let mut conditionals = ConditionalContext::empty();
    let mut in_changelog = false;
    for (index, range) in raw.iter().enumerate() {
        let number = index + 1;
        let line_text = &text[range.start..range.end];
        let trimmed = line_text.trim_start();
        let indent = line_text.len() - trimmed.len();
        let macro_depth = depths[index];
        let continuation = continuations[index];
        // Only a top-level line mutates context: a
        // macro-body line keeps its shape kind and a
        // continuation line carries its opener's kind,
        // and both leave section, conditional, changelog,
        // and comment-block state exactly as they found
        // it, inheriting the opener's snapshot.
        let top_level = macro_depth == 0 && continuation.is_none();

        let mut comment_block = None;
        let mut conditional_issue = None;
        let kind = if let Some(continuation) = continuation {
            LineKind::Continuation(continuation)
        } else if trimmed.is_empty() {
            LineKind::Blank
        } else if trimmed.starts_with('#') {
            if top_level {
                comment_block = Some(join_comment_block(&mut comment_blocks, number, range));
            }
            LineKind::Comment(CommentLine {
                text: trimmed.trim_end(),
            })
        } else if in_changelog {
            LineKind::Body
        } else if let Some((token, args)) = first_token(line_text)
            && token.starts_with('%')
        {
            let token_at = range.start + indent;
            let token_span = token_at..token_at + token.len();
            if let Some(kind) = SectionKind::classify(token) {
                if top_level {
                    section = Some(SectionContext { kind, line: number });
                    if kind == SectionKind::Changelog {
                        in_changelog = true;
                    }
                }
                LineKind::Section(SectionLine {
                    kind,
                    token,
                    token_span,
                    args,
                })
            } else if let Some(kind) = ConditionalKind::classify(token).or_else(|| {
                // A glued native opener or a macro-defined
                // opener (`%ifpython2`) opens the same
                // block a native `%if` does. An unknown
                // macro spelling in a scriptlet is shell
                // text (`%ifup eth0`), not a guard; a
                // known SUSE macro conditional guards
                // there too.
                conditional_opener(token)
                    .filter(|opener| {
                        !opener.macro_defined
                            || opener.known_macro
                            || !section.is_some_and(|section| section.kind.is_scriptlet())
                    })
                    .map(|opener| opener.kind)
                    .or_else(|| conditional_branch(token))
            }) {
                // A glued native form carries its expression
                // in the token (`%if0%{?fedora}`,
                // `%elifarch%{?unknown} x86_64`): record it
                // whole, not the empty remainder.
                let expression = match token.strip_prefix(kind.as_str()) {
                    Some(rest)
                        if rest
                            .chars()
                            .next()
                            .is_some_and(|ch| ch == '%' || ch.is_ascii_digit()) =>
                    {
                        line_text[indent + kind.as_str().len()..].trim()
                    }
                    _ => args,
                };
                if top_level {
                    if kind.is_opener() {
                        conditionals = conditionals.push(ConditionalFrame {
                            kind,
                            opener_token: token,
                            line: number,
                            expression,
                            branch_kind: kind,
                            branch_token: token,
                            branch_line: number,
                            branch_expression: expression,
                        });
                    } else if kind.is_branch() {
                        match conditionals.innermost() {
                            None => conditional_issue = Some(ConditionalIssue::Unmatched),
                            // A second `%else`, or an `%elif`
                            // after `%else`, is rpm-invalid:
                            // visible, and the branch stays
                            // the first `%else`.
                            Some(frame) if frame.branch_kind == ConditionalKind::Else => {
                                conditional_issue = Some(if kind == ConditionalKind::Else {
                                    ConditionalIssue::DuplicateElse
                                } else {
                                    ConditionalIssue::ElifAfterElse
                                });
                            }
                            Some(frame) => {
                                let mut frame = frame.clone();
                                frame.branch_kind = kind;
                                frame.branch_token = token;
                                frame.branch_line = number;
                                frame.branch_expression = expression;
                                conditionals = conditionals.replace_innermost(frame);
                            }
                        }
                    } else if conditionals.is_empty() {
                        conditional_issue = Some(ConditionalIssue::Unmatched);
                    }
                }
                LineKind::Conditional(ConditionalLine {
                    kind,
                    token,
                    token_span,
                    expression,
                })
            } else if let Some(kind) = ParserDirectiveKind::classify(token) {
                if top_level && kind == ParserDirectiveKind::Dnl {
                    comment_block = Some(join_comment_block(&mut comment_blocks, number, range));
                }
                LineKind::ParserDirective(ParserLine {
                    kind,
                    token,
                    token_span,
                    args,
                })
            } else if is_directive_token(token) {
                LineKind::Directive(DirectiveLine {
                    name: &token[1..],
                    token,
                    token_span,
                    rest: &line_text[indent + token.len()..],
                    args,
                    indent,
                })
            } else {
                LineKind::Body
            }
        } else if let Some(tag) = parse_tag(line_text, range.start) {
            LineKind::Tag(tag)
        } else {
            LineKind::Body
        };

        // The snapshot includes this line's own conditional
        // effect; an `%endif` frame closes after it.
        let snapshot = conditionals.clone();
        if top_level
            && matches!(
                kind,
                LineKind::Conditional(ConditionalLine {
                    kind: ConditionalKind::EndIf,
                    ..
                })
            )
        {
            conditionals = conditionals.pop();
        }

        lines.push(SpecLine {
            number,
            span: range.clone(),
            text: line_text,
            kind,
            section,
            conditionals: snapshot,
            conditional_issue,
            comment_block,
            macro_depth,
            continued: continuation.is_some(),
            context_exact: context_exact[index],
        });
    }

    SpecDocument {
        text,
        lines,
        comment_blocks,
        macro_spans: spans,
        unclosed_conditionals: conditionals.iter().cloned().collect(),
    }
}

/// Join a comment line to the open comment block when it is
/// consecutive with it, else open a new block; returns the
/// block index.
fn join_comment_block(
    blocks: &mut Vec<CommentBlock>,
    number: usize,
    range: &Range<usize>,
) -> usize {
    match blocks.last_mut() {
        Some(block) if block.last_line + 1 == number => {
            block.last_line = number;
            block.span.end = range.end;
            blocks.len() - 1
        }
        _ => {
            blocks.push(CommentBlock {
                first_line: number,
                last_line: number,
                span: range.clone(),
            });
            blocks.len() - 1
        }
    }
}

/// The first whitespace-delimited token of a line and the
/// trimmed remainder after it.
fn first_token(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    Some((&trimmed[..end], trimmed[end..].trim()))
}

/// Whether a token is a `%name` directive shape: `%`, then a
/// letter or `_`, then letters, digits, `_`, or `-`
/// (`%patch0`, `%make_build`). A macro expansion or a list
/// entry spelled `%{name}.patch` is not.
fn is_directive_token(token: &str) -> bool {
    let mut chars = token.chars();
    chars.next() == Some('%')
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Parse one line as a tag line, or `None` when it is not
/// one, under the [`TagLine`] grammar: leading whitespace,
/// an ASCII-letter tag name, an optional attached number
/// (digits or a macro expansion), an optional `(qualifier)`
/// after the number with optional whitespace before it,
/// optional whitespace before the colon, the colon, and the
/// value. Anything else — a comment, a directive, prose with
/// a colon later in the line (`see https://example.com`), a
/// suffixed name (`Patchfoo:` is the tag `Patchfoo`, never
/// `Patch`), junk between the tag and the colon
/// (`Patch 1:`) — is not a tag line and returns `None`,
/// never a guessed parse. Spans are byte ranges in `line`.
/// The value is the raw remainder trimmed at both ends,
/// macros and any trailing comment left as written: a
/// comment-only value stays `# comment` here and reads as
/// present-but-empty in [`crate::spec::parse_spec`].
/// Judging the value is the consumer's rule, not the
/// model's. A grammatical tag is not necessarily a tag
/// `parse_spec` records: generic number/qualifier shapes
/// (`Name(foo):`, `Name%{n}:`, `Patch0(foo):`) parse here
/// and record nothing there.
pub fn parse_tag_line(line: &str) -> Option<TagLine<'_>> {
    parse_tag(line, 0)
}

/// Parse one line as a bare `%directive` line, or `None`
/// when it is not one: the classification counterpart of
/// [`parse_tag_line`] for section headers, conditional
/// directives and parser directives. The directive word is
/// ASCII letters and underscores and ends at a word
/// boundary: whitespace or the end of the line must follow
/// it, so a longer macro name (`%files-foo`, `%define2`), a
/// suffixed token (`%files.foo`), a numbered invocation
/// (`%patch0`), a parenthesised invocation (`%attr(...)`,
/// `%if(0)`) and a macro-expansion statement (`%{...}`,
/// `%(...)`) are macro invocations, not directives, and
/// return `None`. Spans are byte ranges in `line`.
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
    let token = &line[indent..indent + 1 + name_len];
    Some(DirectiveLine {
        name,
        token,
        token_span: indent..indent + token.len(),
        rest: after,
        args: after.trim(),
        indent,
    })
}

/// Read a tag-shaped line at `line_start` in its document,
/// or `None` when the line is not one, under the
/// [`TagLine`] grammar. The shapes
/// [`crate::spec::numbered_tag_definition`] accepts for
/// `Source:`/`Patch:` are tag shapes here too — the macro
/// number is consumed by the one shared reader — and junk
/// between the name and the colon (`Patch 1:`, `Patchfoo:`
/// is its own tag name, `FOO=bar:`) is not a tag.
fn parse_tag(line: &str, line_start: usize) -> Option<TagLine<'_>> {
    let indent = line.len() - line.trim_start().len();
    let rest = &line[indent..];
    let name_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
    if name_len == 0 {
        return None;
    }
    let (name, rest) = rest.split_at(name_len);
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (digits, mut rest) = rest.split_at(digits_len);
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
    // and `parse_spec` records the `Requires` form, so the
    // line model reads it too and records the spelling.
    // Without a qualifier the same whitespace is the
    // whitespace before the colon, judged below.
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
    let value = trimmed.strip_prefix(':')?.trim();
    // The value is the trimmed suffix of the line, so it
    // ends where the trimmed line ends (an empty value is
    // an empty span there).
    let value_at = line_start + line.trim_end().len() - value.len();
    Some(TagLine {
        name,
        name_span: line_start + indent..line_start + indent + name.len(),
        number,
        qualifier,
        value,
        value_span: value_at..value_at + value.len(),
        indent,
        whitespace_before_colon,
        whitespace_before_qualifier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "\
# leading comment
# second line
Name:           foo
Version:        2.0
Source0:        %{name}-%{version}.tar.gz
patch%{n}:      fix.patch
Requires(post): bar
%ifarch x86_64
BuildRequires:  baz
%else
BuildRequires:  qux
%endif
%PACKAGE -n foo-doc
Summary:        docs
%Description
Prose Name: not a tag read
%prep
%autosetup -p1
%changelog
* Fri Dec 25 2026 Someone - 2.0-1
- Version: 9.9 and %if spelled in prose
";

    #[test]
    fn document_classifies_lines_with_numbers_spans_and_context() {
        let doc = parse_document(SPEC);
        assert_eq!(doc.lines.len(), 21);
        for (index, line) in doc.lines.iter().enumerate() {
            assert_eq!(line.number, index + 1);
            assert_eq!(&SPEC[line.span.clone()], line.text);
        }
        // Comment block: lines 1-2, one block.
        assert_eq!(doc.comment_blocks.len(), 1);
        assert_eq!(doc.comment_blocks[0].first_line, 1);
        assert_eq!(doc.comment_blocks[0].last_line, 2);
        assert_eq!(doc.lines[0].comment_block, Some(0));
        assert_eq!(doc.lines[1].comment_block, Some(0));
        assert_eq!(doc.lines[2].comment_block, None);

        let name = doc.line(3).expect("Name line").tag().expect("tag");
        assert!(name.is("name"));
        assert_eq!(name.value, "foo");
        assert_eq!(&SPEC[name.name_span.clone()], "Name");
        assert_eq!(&SPEC[name.value_span.clone()], "foo");
        assert_eq!(name.number, TagNumber::Bare);
        assert!(doc.line(3).expect("line").in_preamble());

        let source = doc.line(5).expect("Source line").tag().expect("tag");
        assert_eq!(source.number, TagNumber::Numbered("0"));
        let patch = doc.line(6).expect("Patch line").tag().expect("tag");
        assert!(patch.is("Patch"));
        assert_eq!(patch.number, TagNumber::Macro);
        let requires = doc.line(7).expect("Requires line").tag().expect("tag");
        assert_eq!(requires.qualifier, Some("post"));

        // Conditional context: the opener and the guarded tag
        // carry the frame, %else updates the branch, %endif
        // carries the closing frame, the next line is clear.
        assert_eq!(doc.line(8).expect("line").conditional_depth(), 1);
        let guarded = doc.line(9).expect("line");
        assert_eq!(guarded.conditional_depth(), 1);
        assert_eq!(guarded.conditionals[0].kind, ConditionalKind::IfArch);
        assert_eq!(guarded.conditionals[0].expression, "x86_64");
        assert_eq!(guarded.conditionals[0].line, 8);
        let branch = doc.line(11).expect("line");
        assert_eq!(branch.conditionals[0].branch_kind, ConditionalKind::Else);
        assert_eq!(branch.conditionals[0].branch_line, 10);
        assert_eq!(doc.line(12).expect("line").conditional_depth(), 1);
        assert_eq!(doc.line(13).expect("line").conditional_depth(), 0);
        assert!(doc.unclosed_conditionals.is_empty());

        // Section classification is exact and
        // case-insensitive, token as written.
        let package = doc.line(13).expect("line");
        assert!(matches!(
            package.kind,
            LineKind::Section(SectionLine {
                kind: SectionKind::Package,
                token: "%PACKAGE",
                ..
            })
        ));
        assert!(package.in_preamble());
        assert!(doc.line(14).expect("line").in_preamble());
        let description = doc.line(15).expect("line");
        assert_eq!(
            description.section.map(|s| s.kind),
            Some(SectionKind::Description)
        );
        assert!(!doc.line(16).expect("line").in_preamble());
        assert!(matches!(
            doc.line(18).expect("line").kind,
            LineKind::Directive(DirectiveLine {
                token: "%autosetup",
                ..
            })
        ));

        // Changelog prose is body, never a tag or conditional.
        assert!(matches!(doc.line(21).expect("line").kind, LineKind::Body));
        assert_eq!(doc.line(21).expect("line").conditional_depth(), 0);

        // Numbered-tag iteration agrees with the definitions.
        let patches: Vec<_> = doc.numbered_tags("patch").collect();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].0.number, 6);
        let sources: Vec<_> = doc.numbered_tags("Source").collect();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].1.value, "%{name}-%{version}.tar.gz");
    }

    #[test]
    fn document_nested_conditionals_and_unmatched_forms() {
        let doc = parse_document(
            "%if 1\n%ifarch aarch64\nName: foo\n%endif\n%elifos linux\n%endif\n%endif\n%else\n",
        );
        assert_eq!(doc.line(3).expect("line").conditional_depth(), 2);
        assert_eq!(
            doc.line(3).expect("line").conditionals[1].kind,
            ConditionalKind::IfArch
        );
        // After the inner %endif the outer frame branches.
        let elif = doc.line(5).expect("line");
        assert_eq!(elif.conditional_depth(), 1);
        assert_eq!(elif.conditionals[0].branch_kind, ConditionalKind::ElifOs);
        // Unmatched %endif/%else carry no frame for themselves.
        assert_eq!(doc.line(7).expect("line").conditional_depth(), 0);
        assert_eq!(doc.line(8).expect("line").conditional_depth(), 0);
        assert!(doc.unclosed_conditionals.is_empty());

        let open = parse_document("%if 1\nName: foo\n");
        assert_eq!(open.unclosed_conditionals.len(), 1);
        assert_eq!(open.unclosed_conditionals[0].line, 1);
    }

    #[test]
    fn document_elifnarch_and_elifnos_do_not_branch() {
        // rpm has no `%elifnarch` / `%elifnos` branch: the
        // lines are not conditionals, the open frame keeps
        // its opener branch, and `%else` is the branch.
        let doc = parse_document(
            "%if 0\nName: a\n%elifnarch aarch64\nName: b\n%elifnos linux\nName: c\n%else\nName: d\n%endif\n",
        );
        for line_no in [3, 4, 5, 6] {
            let line = doc.line(line_no).expect("line");
            assert_eq!(line.conditional_depth(), 1, "line {line_no}");
            assert_eq!(
                line.conditionals[0].branch_kind,
                ConditionalKind::If,
                "line {line_no}"
            );
        }
        let else_line = doc.line(7).expect("line");
        assert_eq!(else_line.conditionals[0].branch_kind, ConditionalKind::Else);
        assert!(doc.unclosed_conditionals.is_empty());
    }

    #[test]
    fn document_macro_conditional_openers_balance() {
        // SUSE macro packages define conditional openers as
        // macros (python singlespec `%ifpython2` /
        // `%ifpython3` expand to an `%if` guard): the block
        // they open is guarded, `%else` branches it, and
        // `%endif` closes it with no issue, so exact tags
        // after the block stand untainted.
        let doc = parse_document(
            "Name: foo\nVersion: 1.0\n%ifpython2\nRequires: python2-foo\n%else\nRequires: python3-foo\n%endif\n%ifpython3\nRequires: python3-bar\n%endif\nRelease: 1\n",
        );
        assert_eq!(doc.line(4).expect("line").conditional_depth(), 1);
        assert_eq!(
            doc.line(4).expect("line").conditionals[0].opener_token,
            "%ifpython2"
        );
        assert_eq!(
            doc.line(6).expect("line").conditionals[0].branch_kind,
            ConditionalKind::Else
        );
        assert_eq!(doc.line(8).expect("line").conditional_depth(), 1);
        assert_eq!(doc.line(11).expect("line").conditional_depth(), 0);
        assert!(
            doc.lines
                .iter()
                .all(|line| line.conditional_issue.is_none())
        );
        assert!(doc.unclosed_conditionals.is_empty());
        // Nested inside a native guard, and a native guard
        // nested inside it, balance by depth.
        let nested = parse_document(
            "%if 0%{?suse_version}\n%ifpython3\nName: a\n%ifarch x86_64\nName: b\n%endif\n%endif\n%endif\nName: foo\n",
        );
        assert_eq!(nested.line(5).expect("line").conditional_depth(), 3);
        assert_eq!(nested.line(9).expect("line").conditional_depth(), 0);
        assert!(
            nested
                .lines
                .iter()
                .all(|line| line.conditional_issue.is_none())
        );
        // An unclosed macro opener is visible, fail-closed.
        let open = parse_document("%ifpython2\nName: foo\n");
        assert_eq!(open.unclosed_conditionals.len(), 1);
        assert_eq!(open.unclosed_conditionals[0].opener_token, "%ifpython2");
        // A macro-shaped opener in a scriptlet is shell
        // text, not a guard: `%ifup` opens nothing there.
        let scriptlet = parse_document("%post\n%ifup eth0\n%package bar\nSummary: bar\n");
        assert_eq!(scriptlet.line(4).expect("line").conditional_depth(), 0);
        assert!(scriptlet.unclosed_conditionals.is_empty());
        // A known SUSE macro conditional guards in a
        // scriptlet too, parametric forms included.
        let known = parse_document(
            "%post\n%ifpython3\necho py3\n%endif\n%if_python_kind python311\necho kind\n%endif\necho done\n",
        );
        assert_eq!(known.line(3).expect("line").conditional_depth(), 1);
        assert_eq!(known.line(6).expect("line").conditional_depth(), 1);
        assert_eq!(known.line(8).expect("line").conditional_depth(), 0);
        assert!(
            known
                .lines
                .iter()
                .all(|line| line.conditional_issue.is_none())
        );
        // Recorded asymmetry: an unknown macro spelling in
        // a scriptlet opens nothing, so its `%endif` is
        // unmatched and visible, fail-closed downstream.
        let unknown = parse_document("%post\n%iffoo\necho x\n%endif\n");
        assert_eq!(
            unknown.line(4).expect("line").conditional_issue,
            Some(ConditionalIssue::Unmatched)
        );
    }

    #[test]
    fn document_glued_conditional_openers_balance() {
        // The expression glued to the keyword is the same
        // guard: `%if0%{?fedora}` and `%ifarch%{?unknown}`
        // open blocks `%endif` closes, no issue.
        let doc = parse_document(
            "%if0%{?fedora}\nVersion: 2.0\n%else\nVersion: 1.0\n%endif\n%ifarch%{?unknown} x86_64\nRequires: bar\n%endif\nRelease: 1\n",
        );
        assert_eq!(doc.line(2).expect("line").conditional_depth(), 1);
        assert_eq!(doc.line(7).expect("line").conditional_depth(), 1);
        assert_eq!(
            doc.line(7).expect("line").conditionals[0].kind,
            ConditionalKind::IfArch
        );
        assert_eq!(doc.line(9).expect("line").conditional_depth(), 0);
        assert!(
            doc.lines
                .iter()
                .all(|line| line.conditional_issue.is_none())
        );
        assert!(doc.unclosed_conditionals.is_empty());
        // A glued `%elif` branches the open block the same
        // way a glued opener opens one.
        let branch = parse_document(
            "%if 0\nName: a\n%elif0%{?fedora}\nName: b\n%elifarch%{?unknown} x86_64\nName: c\n%endif\n",
        );
        assert_eq!(
            branch.line(4).expect("line").conditionals[0].branch_kind,
            ConditionalKind::Elif
        );
        assert_eq!(branch.line(4).expect("line").conditionals[0].branch_line, 3);
        assert_eq!(
            branch.line(6).expect("line").conditionals[0].branch_kind,
            ConditionalKind::ElifArch
        );
        assert_eq!(branch.line(6).expect("line").conditionals[0].branch_line, 5);
        assert!(branch.unclosed_conditionals.is_empty());
        // Literal scriptlet lines that merely start with a
        // conditional keyword glued to unsupported text open
        // nothing: the following section stands unguarded.
        for literal in ["%if(0)", "%if.foo", "%if-1"] {
            let text = format!("%post\n{literal}\n%files\n/foo\n");
            let doc = parse_document(&text);
            assert_eq!(
                doc.line(3).expect("line").conditional_depth(),
                0,
                "{literal}"
            );
            assert!(doc.unclosed_conditionals.is_empty(), "{literal}");
        }
        // Build shell sections are scriptlets too: an
        // unknown `%if<word>` there is shell text, while a
        // known macro conditional still guards.
        let build = parse_document("%build\n%ifup eth0\n%install\n%ifpython3\necho py3\n%endif\n");
        assert_eq!(build.line(3).expect("line").conditional_depth(), 0);
        assert_eq!(build.line(5).expect("line").conditional_depth(), 1);
        assert!(build.unclosed_conditionals.is_empty());
        // Glued forms record their expression and branch
        // token whole.
        assert_eq!(
            branch.line(4).expect("line").conditionals[0].branch_token,
            "%elif0%{?fedora}"
        );
        assert_eq!(
            branch.line(4).expect("line").conditionals[0].branch_expression,
            "0%{?fedora}"
        );
        assert_eq!(
            branch.line(6).expect("line").conditionals[0].branch_expression,
            "%{?unknown} x86_64"
        );
    }

    #[test]
    fn document_deep_conditional_nesting_shares_snapshots() {
        // 5,000 nested openers: one retained frame per
        // opener, O(1) snapshot per line — a copied stack
        // per line would retain ~12.5M frames here.
        let mut text = String::new();
        for _ in 0..5_000 {
            text.push_str("%if 1\n");
        }
        text.push_str("Name: foo\n%else\nName: bar\n");
        for _ in 0..5_000 {
            text.push_str("%endif\n");
        }
        let doc = parse_document(&text);
        let guarded = doc.line(5_001).expect("guarded line");
        assert_eq!(guarded.conditional_depth(), 5_000);
        assert_eq!(guarded.conditionals.len(), 5_000);
        assert_eq!(guarded.conditionals[0].line, 1);
        assert_eq!(guarded.conditionals[4_999].line, 5_000);
        assert_eq!(guarded.conditionals.iter().count(), 5_000);
        // The branch replaces only the innermost frame;
        // the snapshot before it keeps the opener branch.
        let branch = doc.line(5_003).expect("branch line");
        assert_eq!(
            branch.conditionals[4_999].branch_kind,
            ConditionalKind::Else
        );
        assert_eq!(guarded.conditionals[4_999].branch_kind, ConditionalKind::If);
        assert_eq!(branch.conditionals[0].line, 1);
        let last = doc.lines.last().expect("last line");
        assert_eq!(last.conditional_depth(), 1);
        assert!(doc.unclosed_conditionals.is_empty());
    }

    #[test]
    fn first_macro_span_is_the_first_sorted_span() {
        for text in [
            "a %{outer %(inner) end} b %{second}",
            "%%{name} %{real} %{later}",
            "%{expand:echo '} ; echo '} %{later}",
            "x %{open",
            "no macros %name %%",
            "%(echo %{inner}) %{later}",
        ] {
            assert_eq!(
                first_macro_span(text),
                macro_spans(text).into_iter().next(),
                "{text}"
            );
        }
        // Adjacent references: each first-span read ends at
        // its own closer, so walking them is linear.
        let text = "%{a}".repeat(1_000);
        let mut rest = text.as_str();
        let mut count = 0;
        while let Some(span) = first_macro_span(rest) {
            assert_eq!(span.span.start, 0);
            rest = &rest[span.span.end..];
            count += 1;
        }
        assert_eq!(count, 1_000);
        assert!(rest.is_empty());
        // Adjacent quoted-closer references under one
        // shared budget: each span reads exact and the
        // walk stays linear instead of rescanning the
        // quote-bearing suffix per span to size a fresh
        // simulation budget.
        let text = "%{?x:\"}\"}".repeat(32_000);
        let mut budget = text.len().saturating_mul(8).saturating_add(4096);
        let mut rest = text.as_str();
        let mut count = 0;
        let started = std::time::Instant::now();
        while let Some(span) = first_macro_span_with_budget(rest, &mut budget) {
            assert_eq!(span.span.start, 0);
            assert!(span.closed && span.exact, "{span:?}");
            rest = &rest[span.span.end..];
            count += 1;
        }
        assert_eq!(count, 32_000);
        assert!(rest.is_empty());
        #[cfg(not(debug_assertions))]
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "quoted-closer span walk took {:?}",
            started.elapsed()
        );
        #[cfg(debug_assertions)]
        let _ = started;
    }

    #[test]
    fn document_blank_comment_blocks_and_macro_depth() {
        let text = "# one\n\n# two\n# three\n%define body %{expand:\nName: inside\n}\nName: foo\n";
        let doc = parse_document(text);
        assert_eq!(doc.comment_blocks.len(), 2);
        assert_eq!(doc.comment_blocks[1].first_line, 3);
        assert_eq!(doc.comment_blocks[1].last_line, 4);
        assert!(matches!(doc.line(2).expect("line").kind, LineKind::Blank));
        assert!(matches!(
            doc.line(5).expect("line").kind,
            LineKind::ParserDirective(ParserLine {
                kind: ParserDirectiveKind::Define,
                ..
            })
        ));
        // The macro-body continuation is tag-shaped but
        // carries macro depth; the top-level tag does not.
        assert_eq!(doc.line(6).expect("line").macro_depth, 1);
        assert_eq!(doc.line(8).expect("line").macro_depth, 0);
        // A macro spelled in a comment opens no depth.
        let commented = parse_document("# %{unterminated\nName: foo\n");
        assert_eq!(commented.line(2).expect("line").macro_depth, 0);
        assert_eq!(commented.macro_spans.len(), 1);
        assert!(!commented.macro_spans[0].closed);
    }

    #[test]
    fn macro_spans_pin_the_span_contract() {
        // Nesting, both forms, sorted by start.
        let spans = macro_spans("a %{outer %(inner) end} b");
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].kind, MacroKind::Brace);
        assert_eq!(spans[0].depth, 0);
        assert_eq!(
            spans[0].text("a %{outer %(inner) end} b"),
            "%{outer %(inner) end}"
        );
        assert_eq!(spans[1].kind, MacroKind::Paren);
        assert_eq!(spans[1].depth, 1);
        assert!(spans.iter().all(|span| span.closed));

        // %% and \%{ open nothing; \} closes nothing; a bare
        // %name is not a span.
        assert!(macro_spans("%%{name} \\%{name} %name").is_empty());
        let escaped = macro_spans("%{expand:echo \\}}");
        assert_eq!(escaped.len(), 1);
        assert_eq!(escaped[0].text("%{expand:echo \\}}"), "%{expand:echo \\}}");

        // Plain delimiters count on the ancestor frame: the
        // plain { inside %(...) is balanced by the } after
        // foo, so the outer span ends at its final }.
        let text = "%{?with_x:%(echo {)foo}%{P:0}}";
        let spans = macro_spans(text);
        assert_eq!(spans[0].text(text), text);
        assert_eq!(spans[0].depth, 0);

        // Straddling quote: plain macro text, the quoted }
        // ends the span; with the real closer after the
        // closing quote the pair is balanced and inert.
        let text = "%{expand:echo '} ; echo '";
        let spans = macro_spans(text);
        assert_eq!(spans[0].text(text), "%{expand:echo '}");
        let text = "%{expand:echo '} ; echo '}";
        assert_eq!(macro_spans(text)[0].text(text), text);

        // Unterminated runs to the end, visibly unclosed.
        let spans = macro_spans("x %{open");
        assert_eq!(spans.len(), 1);
        assert!(!spans[0].closed);
        assert_eq!(spans[0].span, 2..8);
    }

    #[test]
    fn macro_body_lines_do_not_mutate_document_context() {
        // A %changelog spelled inside a macro body is body
        // text: the tags after the body are preamble tags.
        let doc =
            parse_document("%define body %{expand:\n%changelog\n}\nName: foo\nPatch0: a.patch\n");
        assert_eq!(doc.line(2).expect("line").macro_depth, 1);
        assert!(matches!(
            doc.line(2).expect("line").kind,
            LineKind::Section(SectionLine {
                kind: SectionKind::Changelog,
                ..
            })
        ));
        assert_eq!(doc.line(2).expect("line").section, None);
        assert!(doc.line(4).expect("line").in_preamble());
        assert_eq!(doc.numbered_tags("Patch").count(), 1);

        // %if/%package inside a body open nothing.
        let doc = parse_document(
            "%define body %{expand:\n%if 1\n%package sub\n}\nName: foo\nRequires: bar\n",
        );
        assert_eq!(doc.line(5).expect("line").conditional_depth(), 0);
        assert!(doc.line(5).expect("line").in_preamble());
        assert!(doc.unclosed_conditionals.is_empty());

        // An %endif inside a body closes no outer %if; the
        // real %endif still closes it.
        let doc = parse_document(
            "%if 1\n%define body %{expand:\n%endif\n}\nRequires: bar\n%endif\nRequires: baz\n",
        );
        assert_eq!(doc.line(5).expect("line").conditional_depth(), 1);
        assert_eq!(doc.line(6).expect("line").conditional_depth(), 1);
        assert_eq!(doc.line(7).expect("line").conditional_depth(), 0);
        assert!(doc.unclosed_conditionals.is_empty());

        // A comment line inside a body joins no comment
        // block and does not merge the blocks around it.
        let doc =
            parse_document("# before\n%define body %{expand:\n# inside\n}\n# after\nName: foo\n");
        assert_eq!(doc.comment_blocks.len(), 2);
        assert_eq!(doc.line(3).expect("line").comment_block, None);

        // The real %changelog after a body still stops
        // classification, and a span spelled in %dnl text
        // covers nothing.
        let doc = parse_document("%dnl %{expand:\nName: foo\n%changelog\n- Version: 9.9\n");
        assert_eq!(doc.line(2).expect("line").macro_depth, 0);
        assert!(matches!(doc.line(4).expect("line").kind, LineKind::Body));
    }

    #[test]
    fn macro_spans_balanced_quotes_are_inert_like_the_validator() {
        for text in [
            "%{expand:echo '}'}",
            "%{expand:echo \"}\"}",
            "%{lua:print('}')}x",
            "%{expand:echo '{'}",
            "%{expand:echo \"{\"}",
            "%{expand:$(echo '}')}",
            "%{expand:awk '{print}'}",
        ] {
            let spans = macro_spans(text);
            assert_eq!(spans.len(), 1, "{text}");
            assert!(spans[0].closed, "{text}");
            assert_eq!(spans[0].span.start, 0, "{text}");
        }
        assert_eq!(macro_spans("%{expand:echo '}'}")[0].span, 0..18);
        assert_eq!(macro_spans("%{expand:echo '{'}")[0].span, 0..18);
        // Straddling and unclosed quotes are plain macro
        // text: the span ends at the quoted closer. The
        // same quote pair with the span's real closer after
        // it is balanced and inert instead.
        let text = "%{expand:echo '} ; echo '";
        assert_eq!(macro_spans(text)[0].text(text), "%{expand:echo '}");
        let text = "%{expand:echo '} ; echo '}";
        assert_eq!(macro_spans(text)[0].text(text), text);
        let text = "%{expand:echo '}";
        assert_eq!(macro_spans(text)[0].text(text), text);
        // `%%{` inside the segment is a literal percent
        // segment, never a phantom macro frame keeping the
        // straddling quote inert.
        let text = "%{expand:'}%%{'\n}\n";
        assert_eq!(macro_spans(text)[0].text(text), "%{expand:'}");
        // A balanced quote in a shell construct on a macro
        // body line is body shell state.
        let text = "%define body %{expand:\necho $(echo '}')\n}\nName: foo\n";
        let doc = parse_document(text);
        assert_eq!(doc.line(4).expect("line").macro_depth, 0);
        assert!(doc.line(4).expect("line").in_preamble());
        // A trailing backslash does not let the next line's
        // closer decide the quote: simulation is bounded to
        // the physical line, so the quoted closer ends the
        // span on its own line.
        let text = "%{expand:echo '}' \\\n}\n";
        assert_eq!(macro_spans(text)[0].text(text), "%{expand:echo '}");
        // A macro opener inside a straddling quote segment
        // is live nested macro text.
        let text = "%{expand:echo '%{x}'}";
        let spans = macro_spans(text);
        assert_eq!(spans.len(), 2, "{spans:?}");
        assert!(spans.iter().all(|span| span.closed), "{spans:?}");
        assert_eq!(spans[0].text(text), text);
    }

    #[test]
    fn macro_spans_adjacent_quoted_macros_are_not_quadratic() {
        // Quote simulation stops when the span ends; a
        // line-bound pre-scan per quote made adjacent
        // quoted macros quadratic in line length.
        let text = "%{expand:'x'} ".repeat(40_000);
        let started = std::time::Instant::now();
        let spans = macro_spans(&text);
        assert_eq!(spans.len(), 40_000);
        assert!(spans.iter().all(|span| span.closed));
        #[cfg(not(debug_assertions))]
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "macro_spans took {:?}",
            started.elapsed()
        );
        #[cfg(debug_assertions)]
        let _ = started;
    }

    #[test]
    fn macro_spans_repeated_quotes_in_unclosed_macro_are_not_quadratic() {
        // A define line whose macro does not close on the
        // line: neither quote simulation empties its stack,
        // so rescanning the suffix per quote pair is
        // quadratic in the number of pairs. The span still
        // ends at the closer on the next line.
        for segment in ["'a'", "'{print}'", "'{'"] {
            let text = format!("%define x %{{expand:{}\n}}\n", segment.repeat(40_000));
            let started = std::time::Instant::now();
            let spans = macro_spans(&text);
            assert_eq!(spans.len(), 1, "{segment}");
            assert!(spans[0].closed, "{segment}");
            assert!(spans[0].text(&text).starts_with("%{expand:"), "{segment}");
            assert!(spans[0].text(&text).ends_with('}'), "{segment}");
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "{segment} macro_spans took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
        // Nesting depth multiplies per-quote stack work:
        // a segment with nothing reactive needs no clone,
        // and reactive segments charge depth to the budget.
        for segment in ["'a'", "'{print}'"] {
            let text = format!(
                "{}{}\n}}\n",
                "%{expand:".repeat(20_000),
                segment.repeat(20_000)
            );
            let started = std::time::Instant::now();
            let spans = macro_spans(&text);
            assert_eq!(spans.len(), 20_000, "{segment}");
            #[cfg(not(debug_assertions))]
            assert!(
                started.elapsed() < std::time::Duration::from_millis(100),
                "{segment} at depth macro_spans took {:?}",
                started.elapsed()
            );
            #[cfg(debug_assertions)]
            let _ = started;
        }
        // Shell depth carried on one frame multiplies the
        // same clone: command kinds on a paren frame are
        // charged beside the frame count.
        let text = format!(
            "%(expand:{}{}\n)\n",
            "$(echo ".repeat(20_000),
            "'{print}'".repeat(20_000)
        );
        let started = std::time::Instant::now();
        let spans = macro_spans(&text);
        assert_eq!(spans.len(), 1);
        #[cfg(not(debug_assertions))]
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "shell-depth macro_spans took {:?}",
            started.elapsed()
        );
        #[cfg(debug_assertions)]
        let _ = started;
    }

    #[test]
    fn macro_spans_budget_exhaustion_is_inexact_across_lines() {
        // Repeated reactive quote pairs exhaust the quote
        // simulation budget; the final straddling quote then
        // judges inert, so the fallback span reads past the
        // quoted closer to the `}` on the next line and
        // closes there. That end is the fallback reading,
        // never an exact boundary: the span, the first-span
        // read, and the document context from the covered
        // line on all carry the uncertainty, across the
        // newline the per-line scanner renewal discards.
        let repeated = "'{'".repeat(100);
        let text = format!("%{{expand:{repeated}'}} ; echo '\n}}\nName: foo\n");
        let spans = macro_spans(&text);
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert!(spans[0].closed, "{spans:?}");
        assert!(!spans[0].exact, "{spans:?}");
        assert!(spans[0].text(&text).ends_with("\n}"), "{spans:?}");
        assert_eq!(first_macro_span(&text), spans.into_iter().next());
        // The construct reading of the fallback span is
        // refused whole and reads unclosed, although the
        // fallback span itself closes: no consumer may
        // judge by its boundary.
        let construct = parse_macro_construct(&text, 0).expect("construct");
        assert!(matches!(construct.kind, MacroConstructKind::Unsupported));
        assert!(!construct.closed && !construct.exact);
        // The same shape inside the budget judges exactly:
        // the straddling quote is plain macro text and the
        // span ends at the quoted closer.
        let small = format!("%{{expand:{}'}} ; echo '\n}}\n", "'{'".repeat(2));
        let spans = macro_spans(&small);
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert!(spans[0].closed && spans[0].exact, "{spans:?}");
        assert!(spans[0].text(&small).ends_with("'}"), "{spans:?}");
        // At the end of the text the fallback span is
        // unclosed and inexact, never exact-looking.
        let eof = format!("%{{expand:{repeated}'}} ; echo '");
        let spans = macro_spans(&eof);
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert!(!spans[0].closed && !spans[0].exact, "{spans:?}");
        assert_eq!(spans[0].span.end, eof.len());
        // A span opened later on the tainted line is
        // inexact; a span on the next line, after the
        // tainted span closed, judges with a fresh budget
        // and is exact. A span closed before the taint
        // starts stays exact.
        let text =
            format!("%{{before}} %{{expand:{repeated}'}} ; echo '}} %{{later}}\n%{{next}}\n");
        let spans = macro_spans(&text);
        assert_eq!(spans.len(), 4, "{spans:?}");
        assert!(spans[0].exact, "{spans:?}");
        assert!(!spans[1].exact && spans[1].closed, "{spans:?}");
        assert!(!spans[2].exact, "{spans:?}");
        assert!(spans[3].exact, "{spans:?}");
        // A span opened inside an inexact span on a later
        // line inherits the uncertainty: the stack it
        // opened in is the fallback reading.
        let text = format!("%{{expand:{repeated}'}} ; echo '\n%{{inner}}\n}}\n");
        let spans = macro_spans(&text);
        assert_eq!(spans.len(), 2, "{spans:?}");
        assert!(spans.iter().all(|span| !span.exact), "{spans:?}");
        assert_eq!(spans[1].depth, 1);
    }

    #[test]
    fn parse_document_context_inexact_from_covered_line() {
        // The covered line and every line after it carry
        // inexact context, however the fallback depth reads;
        // a definition after the taint is not presented as
        // a numbered tag, one before it still is.
        let repeated = "'{'".repeat(100);
        let text =
            format!("Patch0: a.patch\n%{{expand:{repeated}'}} ; echo '\n}}\nPatch1: b.patch\n");
        let doc = parse_document(&text);
        assert!(doc.line(1).expect("line").context_exact);
        assert!(doc.line(2).expect("line").context_exact);
        assert_eq!(doc.line(3).expect("line").macro_depth, 1);
        assert!(!doc.line(3).expect("line").context_exact);
        assert_eq!(doc.line(4).expect("line").macro_depth, 0);
        assert!(!doc.line(4).expect("line").context_exact);
        let numbers: Vec<usize> = doc
            .numbered_tags("Patch")
            .map(|(line, _)| line.number)
            .collect();
        assert_eq!(numbers, vec![1]);
        // An inexact span spelled in a comment or in
        // changelog prose counts for no depth and taints no
        // context: the span is inexact, the lines are not.
        for text in [
            format!("# %{{expand:{repeated}'}} ; echo '\n}}\nName: foo\n"),
            format!("%changelog\n- %{{expand:{repeated}'}} ; echo '\n}}\n"),
        ] {
            let doc = parse_document(&text);
            assert_eq!(doc.macro_spans.len(), 1, "{text}");
            assert!(!doc.macro_spans[0].exact, "{text}");
            assert!(doc.lines.iter().all(|line| line.context_exact), "{text}");
            assert!(doc.lines.iter().all(|line| line.macro_depth == 0), "{text}");
        }
    }

    #[test]
    fn numbered_tags_agree_with_numbered_tag_definition() {
        let doc = parse_document(
            "Patch(post): a.patch\nPatch1(post): b.patch\nPatch2: c.patch\n%define body %{expand:\nPatch3: inside.patch\n}\nPatch%{expand:'}'}: quoted.patch\n",
        );
        let numbers: Vec<usize> = doc
            .numbered_tags("Patch")
            .map(|(line, _)| line.number)
            .collect();
        assert_eq!(numbers, vec![3, 7]);
        for line in &doc.lines {
            let definition = crate::spec::numbered_tag_definition(line.text, "Patch");
            let yielded = doc
                .numbered_tags("Patch")
                .any(|(candidate, _)| candidate.number == line.number);
            if line.macro_depth == 0 {
                assert_eq!(
                    yielded,
                    definition.is_some(),
                    "line {}: {}",
                    line.number,
                    line.text
                );
            }
        }
    }

    #[test]
    fn dnl_lines_form_comment_blocks_with_hash_comments() {
        let doc = parse_document("%dnl hello\n%dnl world\nName: foo\n");
        assert_eq!(doc.comment_blocks.len(), 1);
        assert_eq!(doc.comment_blocks[0].first_line, 1);
        assert_eq!(doc.comment_blocks[0].last_line, 2);
        assert_eq!(doc.line(1).expect("line").comment_block, Some(0));
        assert_eq!(doc.line(2).expect("line").comment_block, Some(0));
        // A %dnl between # lines is one run, not two.
        let doc = parse_document("# one\n%dnl two\n# three\n\n%dnl four\nName: foo\n");
        assert_eq!(doc.comment_blocks.len(), 2);
        assert_eq!(doc.comment_blocks[0].last_line, 3);
        assert_eq!(doc.comment_blocks[1].first_line, 5);
        // %DNL is no comment: parser directives are
        // exact-case, so it breaks the block like any other
        // directive line and a span spelled in it counts.
        let doc = parse_document("# one\n%DNL two\n# three\nName: foo\n");
        assert_eq!(doc.comment_blocks.len(), 2);
        assert_eq!(doc.line(2).expect("line").comment_block, None);
        assert!(matches!(
            doc.line(2).expect("line").kind,
            LineKind::Directive(DirectiveLine { token: "%DNL", .. })
        ));
    }

    #[test]
    fn double_else_and_elif_after_else_keep_the_first_else_branch() {
        let doc = parse_document("%if 1\nName: a\n%else\n%else\n%elif 1\n%endif\nName: b\n");
        let line = doc.line(5).expect("line");
        assert_eq!(line.conditional_depth(), 1);
        assert_eq!(line.conditionals[0].branch_kind, ConditionalKind::Else);
        assert_eq!(line.conditionals[0].branch_line, 3);
        assert_eq!(doc.line(7).expect("line").conditional_depth(), 0);
        assert!(doc.unclosed_conditionals.is_empty());
        // The invalid structure is visible on its lines.
        assert_eq!(
            doc.line(4).expect("line").conditional_issue,
            Some(ConditionalIssue::DuplicateElse)
        );
        assert_eq!(
            doc.line(5).expect("line").conditional_issue,
            Some(ConditionalIssue::ElifAfterElse)
        );
        assert_eq!(doc.line(3).expect("line").conditional_issue, None);
        let unmatched = parse_document("%else\n%endif\n%elif 1\n");
        for number in 1..=3 {
            assert_eq!(
                unmatched.line(number).expect("line").conditional_issue,
                Some(ConditionalIssue::Unmatched)
            );
        }
    }

    #[test]
    fn parse_document_depth_sweep_is_not_quadratic() {
        let mut text = String::new();
        for n in 0..20_000 {
            text.push_str(&format!("Source{n}: %{{name}}-%{{version}}.tar.gz\n"));
        }
        let started = std::time::Instant::now();
        let doc = parse_document(&text);
        assert_eq!(doc.lines.len(), 20_000);
        assert_eq!(doc.macro_spans.len(), 40_000);
        assert!(doc.lines.iter().all(|line| line.macro_depth == 0));
        // Release-only bound: the quadratic sweep measured
        // ~0.5s here; a linear sweep is far under this.
        #[cfg(not(debug_assertions))]
        assert!(
            started.elapsed() < std::time::Duration::from_millis(200),
            "parse_document took {:?}",
            started.elapsed()
        );
        #[cfg(debug_assertions)]
        let _ = started;
    }

    #[test]
    fn single_line_tag_reader_parses_the_tag_grammar() {
        let tag = parse_tag_line("Name: foo").unwrap();
        assert!(tag.name_is("name"));
        assert!(tag.is("NAME"));
        assert_eq!(tag.qualifier, None);
        assert_eq!(tag.number, TagNumber::Bare);
        assert_eq!(tag.value, "foo");
        assert_eq!(tag.indent, 0);
        assert!(!tag.whitespace_before_colon);
        assert!(!tag.whitespace_before_qualifier);

        // Indent and whitespace before the colon are
        // recorded, not normalised away; spans are in the
        // line.
        let line = "  Name : foo bar ";
        let tag = parse_tag_line(line).unwrap();
        assert_eq!(tag.indent, 2);
        assert!(tag.whitespace_before_colon);
        assert_eq!(tag.value, "foo bar");
        assert_eq!(&line[tag.name_span.clone()], "Name");
        assert_eq!(&line[tag.value_span.clone()], "foo bar");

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
        // shapes for the consumer to judge, not parse
        // failures.
        let tag = parse_tag_line("Requires():").unwrap();
        assert_eq!(tag.qualifier, Some(""));
        assert_eq!(tag.value, "");
        // A comment-only value stays raw here; `parse_spec`
        // reads the same line as present-but-empty.
        let tag = parse_tag_line("License: # none").unwrap();
        assert_eq!(tag.value, "# none");
        // A grammatical tag `parse_spec` records nothing
        // for still parses.
        assert!(parse_tag_line("Name(foo): bar").is_some());
        assert!(parse_tag_line("Patch0(foo): a.patch").is_some());
    }

    #[test]
    fn single_line_tag_reader_refuses_non_tag_shapes() {
        for line in [
            "",
            "# Name: foo",
            "%define name foo",
            "see https://example.com",
            "Patch 1: fix.patch",
            "Patch %{n}: fix.patch",
            "Patch%{n} junk: fix.patch",
            "Patch%{n: fix.patch",
            "Requires(post: foo",
            "Requires(post)0: foo",
            "Name foo",
            "foo-bar: baz",
            "Foo1Bar: baz",
            "Foo_Bar: baz",
            "1Name: foo",
        ] {
            assert_eq!(parse_tag_line(line), None, "{line:?}");
        }
        // A suffixed name is its own tag, never the prefix
        // tag.
        let tag = parse_tag_line("Patchfoo: fix.patch").unwrap();
        assert!(tag.name_is("Patchfoo"));
        assert!(!tag.name_is("Patch"));
    }

    #[test]
    fn tag_line_allows_whitespace_before_the_qualifier() {
        // rpm accepts whitespace before a tag qualifier,
        // and `parse_spec` already records the `Requires`
        // form: the line model reads the same grammar, in
        // the single-line reader and in the document.
        for line in [
            "Requires (post): /bin/sh",
            "Requires\t(post) : /bin/sh",
            "Summary (fr): bonjour",
        ] {
            let tag = parse_tag_line(line).unwrap_or_else(|| panic!("{line:?}"));
            assert!(tag.qualifier.is_some(), "{line:?}");
            assert!(tag.whitespace_before_qualifier, "{line:?}");
            let text = format!("{line}\n");
            let doc = parse_document(&text);
            let tag = doc.line(1).expect("line").tag().expect("tag");
            assert!(tag.whitespace_before_qualifier, "{line:?}");
        }
        // The spelling is recorded, not normalised away,
        // and whitespace before the colon records
        // separately.
        let tag = parse_tag_line("Requires\t(post) : /bin/sh").unwrap();
        assert!(tag.whitespace_before_colon);
        let tag = parse_tag_line("Requires(post): /bin/sh").unwrap();
        assert!(!tag.whitespace_before_qualifier);
        assert!(!tag.whitespace_before_colon);
        let tag = parse_tag_line("Name : foo").unwrap();
        assert!(!tag.whitespace_before_qualifier);
        assert!(tag.whitespace_before_colon);
        let info = crate::spec::parse_spec("Name: foo\nRequires (post): /bin/sh\n");
        assert_eq!(info.requires, ["/bin/sh"]);
        // A qualified `Summary(fr):` is not the main
        // summary: `spec_tag` does not read it as
        // `Summary`.
        assert_eq!(
            crate::spec::spec_tag("Summary(fr): bonjour", "Summary"),
            None
        );
    }

    #[test]
    fn single_line_directive_reader_requires_a_bare_word() {
        let directive = parse_directive_line("%package -n foo").unwrap();
        assert_eq!(directive.name, "package");
        assert_eq!(directive.token, "%package");
        assert_eq!(directive.rest, " -n foo");
        assert_eq!(directive.args, "-n foo");
        assert_eq!(directive.indent, 0);
        assert!(directive.is_section());
        assert_eq!(directive.section_name(), Some("package"));
        assert!(
            parse_directive_line("%ifarch x86_64")
                .unwrap()
                .is_conditional()
        );
        assert!(parse_directive_line("  %define x y").unwrap().is_parser());
        assert_eq!(parse_directive_line("  %define x y").unwrap().indent, 2);
        // Sections are case-insensitive, conditional and
        // parser directives exact-case: the canonical name
        // is the comparison surface, the spelling as
        // written stays on `name`.
        let directive = parse_directive_line("%DESCRIPTION").unwrap();
        assert_eq!(directive.name, "DESCRIPTION");
        assert_eq!(directive.section_name(), Some("description"));
        assert!(!parse_directive_line("%IF 1").unwrap().is_conditional());
        // Lexical candidate only: `%ifup` spells a possible
        // macro conditional, but in a scriptlet the document
        // model reads it as shell text, not an active guard.
        assert!(parse_directive_line("%ifup eth0").unwrap().is_conditional());
        let scriptlet = parse_document("%post\n%ifup eth0\n");
        assert!(matches!(
            scriptlet.line(2).expect("line").kind,
            LineKind::Directive(_)
        ));
        assert!(!parse_directive_line("%DEFINE x y").unwrap().is_parser());
        for line in [
            "",
            "Name: foo",
            "%{name}",
            "%(echo hi)",
            "%files-foo",
            "%define2 x y",
            "%files.foo",
            "%patch0 -p1",
            "%attr(0644,root,root) /path",
            "%if(0)",
            "%",
        ] {
            assert_eq!(parse_directive_line(line), None, "{line:?}");
        }
        // The document still classifies the numbered
        // invocation as a directive in context, with the
        // same fields filled.
        let doc = parse_document("%prep\n  %patch0 -p1\n");
        assert!(matches!(
            doc.line(2).expect("line").kind,
            LineKind::Directive(DirectiveLine {
                name: "patch0",
                token: "%patch0",
                rest: " -p1",
                args: "-p1",
                indent: 2,
                ..
            })
        ));
    }

    #[test]
    fn document_conditional_and_parser_classification_is_exact_case() {
        // %IF / %DEFINE / %GLOBAL open nothing: they are
        // plain directive lines, the Requires: under them
        // is unguarded, and no definition is recorded.
        // %DESCRIPTION / %Package are sections.
        let doc = parse_document(
            "%IF 1\nRequires: bar\n%ENDIF\n%DEFINE x y\n%GLOBAL scope openai\n%DESCRIPTION\nprose\n%Package devel\nSummary: devel\n",
        );
        for number in [1, 3, 4, 5] {
            assert!(
                matches!(doc.line(number).expect("line").kind, LineKind::Directive(_)),
                "line {number}"
            );
            assert_eq!(doc.line(number).expect("line").conditional_depth(), 0);
        }
        assert_eq!(doc.line(2).expect("line").conditional_depth(), 0);
        assert!(doc.unclosed_conditionals.is_empty());
        assert!(matches!(
            doc.line(6).expect("line").kind,
            LineKind::Section(SectionLine {
                kind: SectionKind::Description,
                ..
            })
        ));
        assert!(doc.line(9).expect("line").in_preamble());
    }

    #[test]
    fn document_tag_shapes_reject_junk() {
        let doc = parse_document(
            "Patch 1: junk.patch\nFOO=bar:baz\n12:30\nSource0 : spaced.tar.gz\nName : spaced\n%{name}.patch\n",
        );
        assert!(matches!(doc.line(1).expect("line").kind, LineKind::Body));
        assert!(matches!(doc.line(2).expect("line").kind, LineKind::Body));
        assert!(matches!(doc.line(3).expect("line").kind, LineKind::Body));
        let source = doc.line(4).expect("line").tag().expect("tag");
        assert_eq!(source.number, TagNumber::Numbered("0"));
        assert_eq!(source.value, "spaced.tar.gz");
        assert_eq!(
            doc.line(5).expect("line").tag().expect("tag").value,
            "spaced"
        );
        assert!(matches!(doc.line(6).expect("line").kind, LineKind::Body));
    }

    #[test]
    fn changelog_literal_span_and_hazards() {
        let doc = parse_document(
            "Name: foo\n%changelog\n* Mon Jan 01 2024 A <a@b> - 1-1\n- fix %%{version} note\n",
        );
        let section = doc.changelog().expect("changelog");
        assert_eq!(section.directive_line, 2);
        assert_eq!(
            section.body_text,
            "* Mon Jan 01 2024 A <a@b> - 1-1\n- fix %%{version} note\n"
        );
        assert_eq!(&doc.text[section.body.clone()], section.body_text);
        assert!(section.is_literal(), "{:?}", section.hazards);

        // No section, and a macro-body spelling opens none.
        assert!(parse_document("Name: foo\n").changelog().is_none());
        assert!(
            parse_document("%define body %{expand:\n%changelog\n}\nName: foo\n")
                .changelog()
                .is_none()
        );

        // Guarded, argument-carrying, unclosed.
        let doc = parse_document("%if 1\n%changelog foo\n- entry\n");
        let section = doc.changelog().expect("changelog");
        assert_eq!(
            section.hazards,
            [
                ChangelogHazard::Guarded { depth: 1 },
                ChangelogHazard::Arguments,
                ChangelogHazard::UnclosedConditional,
            ]
        );
        assert!(!section.is_literal());

        // A real section after the changelog and a macro
        // line in the body are hazards, never swallowed.
        let doc = parse_document(
            "Name: foo\n%changelog\n- entry\n%files\n/usr/bin/foo\n%{expand:echo hi}\n",
        );
        let section = doc.changelog().expect("changelog");
        assert_eq!(
            section.hazards,
            [
                ChangelogHazard::DirectiveInBody { line: 4 },
                ChangelogHazard::DirectiveInBody { line: 6 },
            ]
        );

        // Macro-expansion openings in the body are hazards;
        // a literal %% line stays literal.
        let doc =
            parse_document("Name: foo\n%changelog\n%% literal\n%?name\n%!?name\n%[1+1]\n  %-x\n");
        let section = doc.changelog().expect("changelog");
        assert_eq!(
            section.hazards,
            [
                ChangelogHazard::DirectiveInBody { line: 4 },
                ChangelogHazard::DirectiveInBody { line: 5 },
                ChangelogHazard::DirectiveInBody { line: 6 },
                ChangelogHazard::DirectiveInBody { line: 7 },
            ]
        );

        // A backslash-continued %changelog is definition
        // body text and opens no section; the real one
        // after it does.
        for opener in ["%define foo \\", "%global foo \\"] {
            let text = format!("{opener}\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert!(doc.changelog().is_none(), "{opener}");
        }
        // A column-0 `%dnl` consumes no continuation: the
        // `%changelog` after it stands.
        let doc = parse_document("%dnl \\\n%changelog\n- entry\n");
        assert_eq!(doc.changelog().expect("changelog").directive_line, 2);
        let doc = parse_document("%define foo \\\\ \n%changelog\n- entry\n");
        assert!(doc.changelog().is_some());
        let doc = parse_document("%define foo \\\n%changelog\nName: foo\n%changelog\n- entry\n");
        let section = doc.changelog().expect("changelog");
        assert_eq!(section.directive_line, 4);
        assert!(section.is_literal(), "{:?}", section.hazards);

        // Backslash before trailing whitespace continues
        // nothing, and neither does a non-definition root.
        for text in [
            "%define foo \\ \n%changelog\n- entry\n",
            "Name: foo \\\n%changelog\n- entry\n",
            "%undefine foo \\\n%changelog\n- entry\n",
        ] {
            let doc = parse_document(text);
            let section = doc.changelog().expect("changelog");
            assert_eq!(section.directive_line, 2, "{text}");
            assert!(section.is_literal(), "{text}: {:?}", section.hazards);
        }

        // Conditionals between a continued spelling and
        // the real directive still track: guarded and
        // unmatched shapes are hazards, never literal.
        let doc = parse_document("%define foo \\\n%changelog\n%if 1\n%changelog\n- entry\n");
        let section = doc.changelog().expect("changelog");
        assert_eq!(section.directive_line, 4);
        assert!(
            section
                .hazards
                .contains(&ChangelogHazard::Guarded { depth: 1 })
        );
        assert!(
            section
                .hazards
                .contains(&ChangelogHazard::UnclosedConditional)
        );
        let doc = parse_document("%define foo \\\n%changelog\n%endif\n%changelog\n- entry\n");
        let section = doc.changelog().expect("changelog");
        assert_eq!(
            section.hazards,
            [ChangelogHazard::ConditionalIssue { line: 3 }]
        );

        // Odd leading percents in the body are hazards.
        let doc = parse_document("Name: foo\n%changelog\n%%%define x y\n%%%% literal\n");
        let section = doc.changelog().expect("changelog");
        assert_eq!(
            section.hazards,
            [ChangelogHazard::DirectiveInBody { line: 3 }]
        );

        // Glued-option definition roots continue too.
        for opener in ["%define-eg foo \\", "%define-e foo \\", "%define-g foo \\"] {
            let text = format!("{opener}\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert!(doc.changelog().is_none(), "{opener}");
            assert!(doc.line(2).expect("line").continued, "{opener}");
        }

        // Continued lines are body text for every kind
        // consumer: no tag, version, numbered definition,
        // or changelog stop reads through one.
        let doc = parse_document(
            "%define foo \\\nVersion: 9.9\nName: foo\nVersion: 1.0\n%define bar \\\nPatch0: evil.patch\n%changelog\n- entry\n",
        );
        assert!(doc.line(2).expect("line").continued);
        assert!(doc.numbered_tags("Patch").next().is_none());
        let info = crate::spec::parse_spec(
            "%define foo \\\nVersion: 9.9\nName: foo\nVersion: 1.0\n%changelog\n- entry\n",
        );
        assert_eq!(info.version.as_deref(), Some("1.0"));
        assert!(info.has_changelog);
        assert_eq!(
            crate::spec::extract_spec_version("%define foo \\\nVersion: 9.9\nVersion: 1.0\n")
                .as_deref(),
            Some("1.0")
        );

        // Invalid conditional structure before the directive
        // is a hazard.
        let doc = parse_document("%endif\n%changelog\n- entry\n");
        let section = doc.changelog().expect("changelog");
        assert_eq!(
            section.hazards,
            [ChangelogHazard::ConditionalIssue { line: 1 }]
        );

        // CRLF directive terminator is not body text.
        let doc = parse_document("Name: foo\r\n%changelog\r\n- entry\r\n");
        let section = doc.changelog().expect("changelog");
        assert_eq!(section.body_text, "- entry\r\n");
        assert!(section.is_literal(), "{:?}", section.hazards);
    }
    #[test]
    fn macro_construct_interior_is_typed() {
        // Plain, conditional plain, directive tail split.
        let text = "%setup -q";
        let construct = parse_macro_construct(text, 0).expect("plain");
        assert_eq!(construct.span, 0..6);
        assert_eq!(construct.tail, " -q");
        assert!(construct.closed && construct.exact);
        assert_eq!(construct.name(), Some("setup"));
        assert_eq!(construct.conditional(), None);
        assert_eq!(construct.argument(), None);
        assert!(matches!(
            construct.kind,
            MacroConstructKind::Plain { name: "setup", .. }
        ));

        for (text, conditional) in [
            ("%?foo bar", MacroConditional::IfDefined),
            ("%!?foo bar", MacroConditional::IfUndefined),
            ("%?!foo bar", MacroConditional::IfUndefined),
        ] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert_eq!(construct.name(), Some("foo"), "{text}");
            assert_eq!(construct.conditional(), Some(conditional), "{text}");
            assert_eq!(construct.tail, " bar", "{text}");
        }

        // Brace forms: bare, colon argument, whitespace
        // argument, conditional with value.
        let construct = parse_macro_construct("%{version}", 0).expect("brace");
        assert_eq!(construct.name(), Some("version"));
        assert_eq!(construct.argument(), None);
        let construct = parse_macro_construct("%{expand:echo hi} tail", 0).expect("colon");
        let argument = construct.argument().expect("argument");
        assert_eq!(argument.text, "echo hi");
        assert_eq!(argument.separator, MacroArgumentSeparator::Colon);
        assert_eq!(&"%{expand:echo hi} tail"[argument.span.clone()], "echo hi");
        assert_eq!(construct.tail, " tail");
        let construct = parse_macro_construct("%{foo  -a bar}", 0).expect("space");
        let argument = construct.argument().expect("argument");
        assert_eq!(argument.text, "-a bar");
        assert_eq!(argument.separator, MacroArgumentSeparator::Whitespace);
        // The negated brace conditional reads in either
        // marker order, bare and with a value: name,
        // conditional, argument, and span agree.
        for text in ["%{!?foo:fallback}", "%{?!foo:fallback}"] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert_eq!(construct.span, 0..text.len(), "{text}");
            assert_eq!(construct.name(), Some("foo"), "{text}");
            assert_eq!(
                construct.conditional(),
                Some(MacroConditional::IfUndefined),
                "{text}"
            );
            assert_eq!(
                construct.argument().expect("arg").text,
                "fallback",
                "{text}"
            );
        }
        for text in ["%{!?foo}", "%{?!foo}"] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert_eq!(construct.span, 0..text.len(), "{text}");
            assert_eq!(construct.name(), Some("foo"), "{text}");
            assert_eq!(
                construct.conditional(),
                Some(MacroConditional::IfUndefined),
                "{text}"
            );
            assert_eq!(construct.argument(), None, "{text}");
        }
        let construct = parse_macro_construct("%{define:name body}", 0).expect("define");
        assert_eq!(construct.name(), Some("define"));
        assert_eq!(construct.argument().expect("arg").text, "name body");

        // Name span points at the name as written.
        let text = "x %{?foo:bar}";
        let construct = parse_macro_construct(text, 2).expect("offset");
        assert_eq!(construct.span, 2..13);
        let MacroConstructKind::Brace { name_span, .. } = construct.kind else {
            panic!("brace kind");
        };
        assert_eq!(&text[name_span], "foo");

        // Escaped, shell, expression, parameter, other.
        assert!(matches!(
            parse_macro_construct("%%foo", 0).expect("escaped").kind,
            MacroConstructKind::Escaped
        ));
        let shell = parse_macro_construct("%(echo hi) tail", 0).expect("shell");
        assert!(matches!(shell.kind, MacroConstructKind::Shell));
        assert_eq!(shell.tail, " tail");
        let expr = parse_macro_construct("%[1+2] tail", 0).expect("expr");
        assert!(matches!(expr.kind, MacroConstructKind::Expression));
        assert!(expr.closed);
        for text in ["%{1}", "%{*}", "%{#}", "%{-a}", "%{-a*}"] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(
                    construct.kind,
                    MacroConstructKind::Parameter { value: None, .. }
                ),
                "{text}"
            );
        }
        let construct = parse_macro_construct("%{?-a:value}", 0).expect("cond option");
        assert!(matches!(
            construct.kind,
            MacroConstructKind::Parameter {
                value: Some("value"),
                ..
            }
        ));
        for text in ["%", "%1", "%-a", "% foo"] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(construct.kind, MacroConstructKind::Other),
                "{text}"
            );
        }

        // Constructed names and exotic tails are
        // Unsupported, never a guessed name; unclosed is
        // visible.
        for text in [
            "%{{name}}",
            "%{foo-bar}",
            "%{define name body}",
            "%{9lives}",
        ] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(construct.kind, MacroConstructKind::Unsupported),
                "{text}"
            );
            assert_eq!(construct.name(), None, "{text}");
        }
        let construct = parse_macro_construct("%{foo:bar", 0).expect("unclosed");
        assert!(!construct.closed);
        assert_eq!(construct.name(), Some("foo"));

        // Empty colon argument stands; conditional option
        // forms carry their value; unclosed expression is
        // visible.
        let construct = parse_macro_construct("%{foo:}", 0).expect("empty arg");
        assert_eq!(construct.argument().expect("arg").text, "");
        for (text, value) in [
            ("%{?-a}", None),
            ("%{?-a:}", Some("")),
            ("%{!-a:value}", Some("value")),
            ("%{?-a value}", None),
        ] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(
                    construct.kind,
                    MacroConstructKind::Parameter { value: got, .. } if got == value
                ),
                "{text}"
            );
        }
        let construct = parse_macro_construct("%[1+", 0).expect("unclosed expr");
        assert!(!construct.closed);
        assert_eq!(construct.span, 0..4);

        // Unclosed parameter forms are refused whole,
        // bare and conditional alike: the interior is
        // incomplete, so no parameter form is judged
        // from it.
        for text in ["%{-a", "%{1", "%{*", "%{#", "%{-a*", "%{?-a", "%{?-a:value"] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(construct.kind, MacroConstructKind::Unsupported),
                "{text}"
            );
            assert!(!construct.closed, "{text}");
        }

        // A literal-space suffix on an option parameter
        // is dropped by rpm and recorded as no value,
        // bare and conditional alike; a tab suffix
        // expands empty in rpm even with the option
        // present, so it is refused, never typed as the
        // parameter it does not expand to.
        for text in ["%{-a }", "%{-a foo bar}", "%{?-a }", "%{?-a foo bar}"] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(
                    construct.kind,
                    MacroConstructKind::Parameter { value: None, .. }
                ),
                "{text}"
            );
            assert!(construct.closed, "{text}");
        }
        // The bare colon suffix is no typed form here:
        // refused whole, never judged as the conditional
        // option form it resembles.
        for text in ["%{-a\tfoo}", "%{?-a\tfoo}", "%{-a:value}"] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(construct.kind, MacroConstructKind::Unsupported),
                "{text}"
            );
        }

        // An unconditional brace `%include` is an unknown
        // tag in rpm, literal text bare or carrying an
        // argument, never an invocation; the conditional
        // form is the generic conditional value form, and
        // the
        // brace `%dnl`/`%bcond_with` forms are real
        // macros.
        for text in ["%{include}", "%{include file}", "%{include:file}"] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(construct.kind, MacroConstructKind::Unsupported),
                "{text}"
            );
            assert_eq!(construct.name(), None, "{text}");
        }
        for text in [
            "%{?include}",
            "%{?include:file}",
            "%{dnl:foo}",
            "%{bcond_with foo}",
        ] {
            let construct = parse_macro_construct(text, 0).expect(text);
            assert!(
                matches!(construct.kind, MacroConstructKind::Brace { .. }),
                "{text}"
            );
        }

        // A multi-digit parameter spelling is no
        // parameter form; a whitespace argument may be
        // empty and still stands.
        let construct = parse_macro_construct("%{10}", 0).expect("multi-digit");
        assert!(matches!(construct.kind, MacroConstructKind::Unsupported));
        let construct = parse_macro_construct("%{foo }", 0).expect("empty argument");
        let argument = construct.argument().expect("argument");
        assert_eq!(argument.text, "");
        assert_eq!(argument.separator, MacroArgumentSeparator::Whitespace);

        // Expression bracket counting is plain: a `]`
        // inside a string ends the construct, exactly
        // where rpm's expression reader stops.
        let construct = parse_macro_construct("%[0 ? \"a]\" : \"b\"] tail", 0).expect("expression");
        assert!(matches!(construct.kind, MacroConstructKind::Expression));
        assert_eq!(construct.span, 0..9);
        assert_eq!(construct.tail, "\" : \"b\"] tail");
        assert!(construct.closed && construct.exact);

        // No construct where none stands.
        assert_eq!(parse_macro_construct("foo", 0), None);
        assert_eq!(parse_macro_construct("%foo", 4), None);
        assert_eq!(parse_macro_construct("%foo", 99), None);
    }

    #[test]
    fn continuation_lines_carry_typed_opener_and_state() {
        // Definition chains; continued lines mutate no
        // section/conditional state and carry the opener.
        let doc =
            parse_document("%if 1\n%define foo \\\n%endif \\\n%package sub\nName: foo\n%endif\n");
        for number in [3, 4] {
            let line = doc.line(number).expect("continued");
            assert!(line.continued, "line {number}");
            assert_eq!(
                line.kind,
                LineKind::Continuation(LineContinuation {
                    opener_line: 2,
                    kind: ContinuationKind::Definition,
                    chains: true,
                }),
                "line {number}"
            );
            assert_eq!(line.conditional_depth(), 1, "line {number}");
            assert!(line.section.is_none(), "line {number}");
        }
        assert_eq!(doc.line(5).expect("name").conditional_depth(), 1);
        assert!(!doc.line(5).expect("name").continued);
        assert_eq!(doc.line(6).expect("endif").conditional_depth(), 1);
        assert!(doc.unclosed_conditionals.is_empty());

        // Plain definitions in comments and mid-text chain
        // like line-start definitions.
        for opener in ["# %define foo \\", "foo %define bar \\", "  %global baz \\"] {
            let text = format!("{opener}\n%changelog \\\n- entry\n%changelog\n- real\n");
            let doc = parse_document(&text);
            assert!(doc.line(2).expect("line").continued, "{opener}");
            assert!(doc.line(3).expect("line").continued, "{opener}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                4,
                "{opener}"
            );
        }

        // A consuming %dnl (mid-text, comment, indented)
        // consumes exactly one line, never chains.
        for opener in ["foo %dnl x \\", "# foo %dnl x \\", "  %dnl x \\"] {
            let text = format!("{opener}\n%changelog \\\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            let line = doc.line(2).expect("consumed");
            assert!(line.continued, "{opener}");
            assert_eq!(
                line.kind,
                LineKind::Continuation(LineContinuation {
                    opener_line: 1,
                    kind: ContinuationKind::Dnl,
                    chains: false,
                }),
                "{opener}"
            );
            assert!(!doc.line(3).expect("real").continued, "{opener}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                3,
                "{opener}"
            );
        }

        // A column-0 %dnl consumes nothing; a glued
        // conditional %dnl is expansion-dependent and the
        // literal model does not consume (fail-closed).
        for opener in ["%dnl x \\", "%?foo%dnl x \\", "%{nil}%dnl x \\"] {
            let text = format!("{opener}\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert!(!doc.line(2).expect("line").continued, "{opener}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                2,
                "{opener}"
            );
        }

        // Conditional/escaped definition spellings and a
        // definition in changelog prose open nothing.
        for text in [
            "%?define foo \\\n%changelog\n- entry\n",
            "\\%define foo \\\n%changelog\n- entry\n",
            "%changelog\n%define foo \\\n- entry\n",
        ] {
            let doc = parse_document(text);
            assert!(!doc.line(2).expect("line").continued, "{text}");
            assert!(doc.changelog().is_some(), "{text}");
        }
        let doc = parse_document("%changelog\n%define foo \\\n%files\n");
        assert!(matches!(doc.line(3).expect("line").kind, LineKind::Body));
        assert!(!doc.line(3).expect("line").continued);

        // A span spelled in a `%dnl` tail or on a consumed
        // `%dnl` line is inert and covers nothing; a span
        // in a definition body counts past the chain.
        for text in [
            "foo %dnl %{expand:\nName: foo\n}\n",
            "foo %dnl x \\\n%{expand:\nName: foo\n}\n",
        ] {
            let doc = parse_document(text);
            let name = doc
                .lines
                .iter()
                .find(|line| line.text == "Name: foo")
                .expect("name line");
            assert_eq!(name.macro_depth, 0, "{text}");
            assert!(name.tag().is_some(), "{text}");
        }
        let doc = parse_document("%define x \\\n%{expand:\nName: foo\n}\nVersion: 1\n");
        assert!(doc.line(2).expect("body").continued);
        assert_eq!(doc.line(3).expect("covered").macro_depth, 1);
        assert!(!doc.line(3).expect("covered").continued);
        assert_eq!(doc.line(5).expect("version").macro_depth, 0);

        // A definition spelled inside a macro body
        // consumes nothing beyond the body standing.
        let doc = parse_document("%{expand:\n%define x \\\n%changelog\n}\n%changelog\n- e\n");
        assert_eq!(doc.line(3).expect("body").macro_depth, 1);
        assert!(!doc.line(3).expect("body").continued);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 5);

        // A span opening in a `%dnl` tail on a definition
        // continuation line is definition body text, not
        // inert discard: the body line's standing, not
        // the `%dnl` spelling, decides, mid-text,
        // column-0, indented, and comment-shaped alike.
        // The lines it covers stand inside the span, and
        // only the `%changelog` after its closer opens
        // the section.
        for body in [
            "foo %dnl %{expand:",
            "%dnl %{expand:",
            "  %dnl %{expand:",
            "# %dnl %{expand:",
            "# %{expand:",
        ] {
            let text = format!("%define x \\\n{body}\n%changelog\n}}\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert!(doc.line(2).expect("body").continued, "{body}");
            let covered = doc.line(3).expect("covered");
            assert_eq!(covered.macro_depth, 1, "{body}");
            assert!(covered.context_exact, "{body}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                5,
                "{body}"
            );
        }
        // The same span on the definition opener line
        // counts too: the definition is reached first,
        // so no discard tail stands on that line.
        let doc =
            parse_document("%define x foo %dnl %{expand:\n%changelog\n}\n%changelog\n- entry\n");
        assert_eq!(doc.line(2).expect("covered").macro_depth, 1);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 4);

        // A definition spelled inside a macro body or in
        // changelog prose grants no continuation, and a
        // `%dnl` spelled inside the body discards
        // nothing there: the span in its tail is a
        // nested counted span, released by its own
        // closer before the outer one. Suppression
        // follows the standing at the spelling offset,
        // never the textual spelling alone.
        let doc = parse_document("%{expand:\n%define x \\\nfoo %dnl %{expand:\n}\n}\nName: foo\n");
        assert!(!doc.line(3).expect("line").continued);
        assert_eq!(doc.line(4).expect("line").macro_depth, 2);
        assert_eq!(doc.line(5).expect("line").macro_depth, 1);
        assert_eq!(doc.line(6).expect("name").macro_depth, 0);
        let doc = parse_document("%changelog\n%define x \\\nfoo %dnl %{expand:\nName: foo\n}\n");
        assert!(!doc.line(3).expect("line").continued);
        assert_eq!(doc.line(4).expect("name").macro_depth, 0);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 1);
        // Suppression never overrides the changelog
        // stop: a definition chain opened on the
        // directive line carries its continuation, but
        // a span in its body is changelog prose and
        // covers nothing, as is a span on the directive
        // line itself.
        let doc = parse_document("%changelog %define x \\\nfoo %dnl %{expand:\nName: foo\n}\n");
        assert!(doc.line(2).expect("line").continued);
        assert_eq!(doc.line(3).expect("name").macro_depth, 0);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 1);
        let doc = parse_document("%changelog %{expand:\nName: foo\n}\n");
        assert_eq!(doc.line(2).expect("name").macro_depth, 0);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 1);

        // Standing is one judgement: a `%changelog`
        // after a macro-body definition spelling stands
        // live and its prose spans cover nothing, and a
        // span opening after a macro body's closer
        // counts even where a `%dnl` spelled inside the
        // body would textually swallow its line.
        let doc =
            parse_document("%{expand:\n%define x \\\n} \\\n%changelog\n%{expand:\nName: foo\n}\n");
        assert_eq!(doc.changelog().expect("changelog").directive_line, 4);
        assert_eq!(doc.line(6).expect("name").macro_depth, 0);
        let doc =
            parse_document("%{expand:\nfoo %dnl x \\\n} %{expand:\n%changelog\n}\nName: foo\n");
        assert_eq!(doc.line(4).expect("covered").macro_depth, 1);
        assert!(doc.changelog().is_none());
        assert_eq!(doc.line(6).expect("name").macro_depth, 0);

        // Glued-option definition roots chain like plain
        // definitions, past the first continuation line.
        let doc = parse_document("%define-eg foo \\\nbar \\\n%changelog\n%changelog\n- entry\n");
        for number in [2, 3] {
            let line = doc.line(number).expect("continued");
            assert!(line.continued, "line {number}");
            assert_eq!(
                line.kind,
                LineKind::Continuation(LineContinuation {
                    opener_line: 1,
                    kind: ContinuationKind::Definition,
                    chains: true,
                }),
                "line {number}"
            );
        }
        assert_eq!(doc.changelog().expect("changelog").directive_line, 4);

        // Standing is judged at the opener's offset, not
        // the line start: a definition or consuming
        // `%dnl` after a multiline span's closer stands
        // top-level and grants its continuation, even
        // though the line starts inside the span.
        for (opener, kind) in [
            ("} %define x \\", ContinuationKind::Definition),
            ("} foo %dnl x \\", ContinuationKind::Dnl),
        ] {
            let text = format!("%{{expand:\n{opener}\n%changelog\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert_eq!(doc.line(2).expect("closer").macro_depth, 1, "{opener}");
            let line = doc.line(3).expect("continued");
            assert!(line.continued, "{opener}");
            assert_eq!(
                line.kind,
                LineKind::Continuation(LineContinuation {
                    opener_line: 2,
                    kind,
                    chains: kind == ContinuationKind::Definition,
                }),
                "{opener}"
            );
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                4,
                "{opener}"
            );
        }
        // The same grant past a definition chain whose
        // body opened the span.
        let doc = parse_document(
            "%define a \\\n%{expand:\n} %define b \\\n%changelog\n%changelog\n- entry\n",
        );
        assert!(doc.line(2).expect("body").continued);
        assert_eq!(doc.line(3).expect("closer").macro_depth, 1);
        assert!(doc.line(4).expect("continued").continued);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 5);

        // An opener before the closer, or after an inner
        // closer the outer span still covers, stands
        // inside the body and grants nothing.
        for text in [
            "%{expand:\n%define x } \\\n%changelog\n- entry\n",
            "%{expand:\nfoo %dnl } \\\n%changelog\n- entry\n",
            "%{expand: %{expand:\n} %define x \\\n%changelog\n}\n%changelog\n- entry\n",
            "%{expand: %{expand:\n} foo %dnl x \\\n%changelog\n}\n%changelog\n- entry\n",
        ] {
            let doc = parse_document(text);
            assert!(!doc.line(3).expect("line").continued, "{text}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                if text.contains("%{expand: %{") { 5 } else { 3 },
                "{text}"
            );
        }

        // A covered opener spelling is inert and does not
        // decide the line: the first opener that stands
        // uncovered after the closer grants.
        for opener in ["%define x } %define y \\", "%dnl } %define y \\"] {
            let text = format!("%{{expand:\n{opener}\n%changelog\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert!(doc.line(3).expect("continued").continued, "{opener}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                4,
                "{opener}"
            );
        }

        // The suppressors are offset-judged alike: a
        // `%dnl` or `#` spelled inside a macro body
        // discards and comments nothing, so a span
        // opening after the closer counts; spelled after
        // the closer, the discard stands and the span in
        // its tail covers nothing.
        for opener in ["foo %dnl } %{expand:", "# } %{expand:"] {
            let text = format!("%{{expand:\n{opener}\n%changelog\n}}\nName: foo\n");
            let doc = parse_document(&text);
            assert_eq!(doc.line(3).expect("covered").macro_depth, 1, "{opener}");
            assert!(doc.changelog().is_none(), "{opener}");
            assert_eq!(doc.line(5).expect("name").macro_depth, 0, "{opener}");
        }
        let doc = parse_document("%{expand:\n} foo %dnl %{expand:\nName: foo\n}\n");
        assert_eq!(doc.line(3).expect("name").macro_depth, 0);
        // A `%changelog` after a closer is no section
        // token: the closer starts the line's token, so
        // only the line-start directive opens.
        let doc = parse_document("%{expand:\n} %changelog\n%changelog\n- entry\n");
        assert_eq!(doc.changelog().expect("changelog").directive_line, 3);

        // A shell span's closer releases the opener the
        // same way, and `%global` grants like `%define`.
        for text in [
            "%(echo\n) %define x \\\n%changelog\n%changelog\n- entry\n",
            "%{expand:\n} %global x \\\n%changelog\n%changelog\n- entry\n",
        ] {
            let doc = parse_document(text);
            assert!(doc.line(3).expect("continued").continued, "{text}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                4,
                "{text}"
            );
        }
        // A glued `%dnl` decides the line only where it
        // stands: covered, it is inert and a definition
        // after the closer grants; standing, it records
        // no continuation and a later definition
        // spelling grants nothing either.
        let doc = parse_document(
            "%{expand:\n%{nil}%dnl } %define y \\\n%changelog\n%changelog\n- entry\n",
        );
        assert!(doc.line(3).expect("continued").continued);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 4);
        let doc = parse_document("%{nil}%dnl %define y \\\n%changelog\n- entry\n");
        assert!(!doc.line(2).expect("line").continued);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 2);

        // A `%dnl` glued to a multiline span's closer
        // consumes nothing: kind is judged from the
        // top-level segment since the last counted span
        // that opened before the line released it, so text
        // inside that span — its closer, body text, a
        // comment spelling, indentation before the closer,
        // a covered definition spelling — is not literal
        // text before the `%dnl`. Glued through a same-line
        // construct is expansion-dependent alike.
        for closer in [
            "}%dnl x \\",
            "}%{nil}%dnl x \\",
            "bar }%dnl x \\",
            "# }%dnl x \\",
            "  }%dnl x \\",
            "%define x }%dnl x \\",
            "%dnl }%dnl x \\",
            "\\% }%dnl x \\",
            "%% }%dnl x \\",
            "}%foo%dnl x \\",
        ] {
            let text = format!("%{{expand:\n{closer}\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert!(!doc.line(3).expect("line").continued, "{closer}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                3,
                "{closer}"
            );
        }
        // Shell and nested closers, a span opened in a
        // definition body, and one opened in a shell
        // section release the judgement the same way.
        for (text, changelog_line) in [
            ("%(echo\n)%dnl x \\\n%changelog\n- entry\n", 3),
            ("%{expand: %{expand:\n}}%dnl x \\\n%changelog\n- entry\n", 3),
            (
                "%define a \\\n%{expand:\n}%dnl x \\\n%changelog\n- entry\n",
                4,
            ),
            ("%build\n%{expand:\n}%dnl x \\\n%changelog\n- entry\n", 4),
        ] {
            let doc = parse_document(text);
            assert!(!doc.line(changelog_line).expect("line").continued, "{text}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                changelog_line,
                "{text}"
            );
        }
        // A glued post-closer `%dnl` also discards nothing
        // and decides the line: a span in its tail counts,
        // and a definition spelling after it grants
        // nothing.
        let doc = parse_document("%{expand:\n}%dnl %{expand:\n%changelog\n}\nName: foo\n");
        assert_eq!(doc.line(3).expect("covered").macro_depth, 1);
        assert!(doc.changelog().is_none());
        assert_eq!(doc.line(5).expect("name").macro_depth, 0);
        let doc = parse_document("%{expand:\n}%dnl %define y \\\n%changelog\n- entry\n");
        assert!(!doc.line(3).expect("line").continued);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 3);

        // Literal text in the segment after the closer
        // still consumes, as does literal text before a
        // same-line construct the `%dnl` is glued to: only
        // counted-span text is excluded from the judgement.
        for (text, consumed_line, changelog_line) in [
            (
                "%{expand:\n} %dnl x \\\n%changelog \\\n%changelog\n- entry\n",
                3,
                4,
            ),
            (
                "%{expand:\n}foo%{nil}%dnl x \\\n%changelog \\\n%changelog\n- entry\n",
                3,
                4,
            ),
            (
                "%{expand:\n}%{nil} %dnl x \\\n%changelog \\\n%changelog\n- entry\n",
                3,
                4,
            ),
            (
                "foo%{nil}%dnl x \\\n%changelog \\\n%changelog\n- entry\n",
                2,
                3,
            ),
            (
                " %{nil}%dnl x \\\n%changelog \\\n%changelog\n- entry\n",
                2,
                3,
            ),
            (
                "%{expand:\n}%% %dnl x \\\n%changelog \\\n%changelog\n- entry\n",
                3,
                4,
            ),
        ] {
            let doc = parse_document(text);
            let consumed = doc.line(consumed_line).expect("consumed");
            assert!(consumed.continued, "{text}");
            assert_eq!(
                consumed.kind,
                LineKind::Continuation(LineContinuation {
                    opener_line: consumed_line - 1,
                    kind: ContinuationKind::Dnl,
                    chains: false,
                }),
                "{text}"
            );
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                changelog_line,
                "{text}"
            );
        }
        // An uncounted span's closer is literal text, not a
        // release: spelled in a comment or a `%dnl` tail,
        // the span covers nothing and the `}` before the
        // `%dnl` makes it consuming.
        for opener in ["# %{expand:", "foo %dnl %{expand:"] {
            let text = format!("{opener}\n}}%dnl x \\\n%changelog \\\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert!(doc.line(3).expect("consumed").continued, "{opener}");
            assert_eq!(
                doc.changelog().expect("changelog").directive_line,
                4,
                "{opener}"
            );
        }
        // A definition glued to the closer stands and
        // grants like one after literal text.
        let doc = parse_document("%{expand:\n}%define x \\\n%changelog\n%changelog\n- entry\n");
        assert!(doc.line(3).expect("continued").continued);
        assert_eq!(doc.changelog().expect("changelog").directive_line, 4);

        // Backslash-CR continues nothing; even runs and
        // trailing whitespace continue nothing.
        for opener in ["%define foo \\\\\r", "%define foo \\\\", "%define foo \\ "] {
            let text = format!("{opener}\n%changelog\n- entry\n");
            let doc = parse_document(&text);
            assert!(!doc.line(2).expect("line").continued, "{opener:?}");
            assert_eq!(doc.changelog().expect("changelog").directive_line, 2);
        }
    }
}
