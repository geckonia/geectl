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
use crate::spec::{
    ConditionalKind, MacroClosers, ParserDirectiveKind, ScanStep, ScannerState, SectionKind,
    TagNumber,
};
use std::ops::Range;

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
}

impl MacroSpan {
    /// The span's text in `source`, the text it was scanned
    /// from.
    pub fn text<'a>(&self, source: &'a str) -> &'a str {
        &source[self.span.clone()]
    }
}

/// Every macro span in `text`, under the [`MacroSpan`]
/// contract, sorted by start offset.
pub fn macro_spans(text: &str) -> Vec<MacroSpan> {
    // Drive the shared scanner state line by line, the way
    // the validator's macro-body scan does: the quote
    // judgement is line-scoped, shell frames inside a body
    // keep it open, and frames carried across a line
    // boundary are body state. Outside a span the scanner
    // is macro-text blind, so comment and changelog spans
    // are recorded raw.
    let mut closers = MacroClosers::default();
    let mut open: Vec<MacroSpan> = Vec::new();
    let mut spans: Vec<MacroSpan> = Vec::new();
    let mut line_start = 0;
    for line in text.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        let content = content.strip_suffix('\r').unwrap_or(content);
        let chars: Vec<(usize, char)> = content
            .char_indices()
            .map(|(at, c)| (line_start + at, c))
            .collect();
        let plain: Vec<char> = chars.iter().map(|(_, c)| *c).collect();
        let mut scanner = ScannerState::document(std::mem::take(&mut closers));
        let mut i = 0;
        while i < chars.len() {
            let (at, c) = chars[i];
            let before = scanner.macro_frame_count();
            match scanner.step(c, &plain[i + 1..], plain.get(i + 1).copied()) {
                ScanStep::MacroOpen | ScanStep::PlainMacroOpen => {
                    let opener = plain[i + 1];
                    open.push(MacroSpan {
                        span: at..at,
                        kind: if opener == '{' {
                            MacroKind::Brace
                        } else {
                            MacroKind::Paren
                        },
                        depth: open.len(),
                        closed: false,
                    });
                    i += 1;
                }
                ScanStep::ShellOpen(_) | ScanStep::EscapedPercent => i += 1,
                _ => {}
            }
            // A delimiter that popped macro frames closes
            // those spans here; shell frames popped along
            // the way were never spans.
            let after = scanner.macro_frame_count();
            for _ in after..before {
                let mut span = open.pop().expect("a popped frame has an open span");
                span.span.end = at + c.len_utf8();
                span.closed = true;
                spans.push(span);
            }
            i += 1;
        }
        closers = scanner.into_closers();
        line_start += line.len();
    }
    // Unterminated spans run to the end of the text, visibly
    // unclosed.
    for mut span in open {
        span.span.end = text.len();
        spans.push(span);
    }
    spans.sort_by(|a, b| {
        a.span
            .start
            .cmp(&b.span.start)
            .then(b.span.end.cmp(&a.span.end))
    });
    spans
}

/// A tag-shaped line: `Name: value`, `Source0: file`,
/// `Patch%{n}: file`, `Requires(post): dep`. The name is as
/// written (tag names are case-insensitive; compare with
/// `eq_ignore_ascii_case`), the number is the
/// [`TagNumber`] shape after it, and the value is the trimmed
/// remainder after the colon, macros and any trailing comment
/// left as written — a lint reads the raw remainder here,
/// where [`crate::spec::parse_spec`] reads its judged value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TagLine<'a> {
    /// The tag name as written, without number or qualifier.
    pub name: &'a str,
    /// Byte range of the name in the document.
    pub name_span: Range<usize>,
    /// The number shape after the name: bare, digits, or a
    /// macro expansion whose number cannot be judged here.
    pub number: TagNumber<'a>,
    /// The parenthesised qualifier as written inside the
    /// parens (`Requires(post):` is `Some("post")`), when one
    /// stands immediately after the name and number.
    pub qualifier: Option<&'a str>,
    /// The trimmed remainder after the tag colon.
    pub value: &'a str,
    /// Byte range of the value in the document; empty at the
    /// end of the trimmed line when the tag carries no value.
    pub value_span: Range<usize>,
}

impl TagLine<'_> {
    /// Whether this tag is `name`, case-insensitively: the
    /// one comparison every tag reader here makes.
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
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
/// [`LineKind::Body`], not a directive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirectiveLine<'a> {
    /// The directive token as written, `%` included.
    pub token: &'a str,
    /// Byte range of the token in the document.
    pub token_span: Range<usize>,
    /// The trimmed remainder after the token.
    pub args: &'a str,
}

/// A comment line: optional indentation, then `#`. The text
/// is the trimmed line as written, `#` included.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommentLine<'a> {
    /// The trimmed comment line as written.
    pub text: &'a str,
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
    /// The opener kind (`%if`, `%ifarch`, …).
    pub kind: ConditionalKind,
    /// The 1-based line number of the opener.
    pub line: usize,
    /// The opener's expression as written.
    pub expression: &'a str,
    /// The branch in effect: the opener itself, or the
    /// `%elif`/`%else` form that last replaced it.
    pub branch_kind: ConditionalKind,
    /// The 1-based line number of the branch directive.
    pub branch_line: usize,
    /// The branch directive's expression as written.
    pub branch_expression: &'a str,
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
    pub conditionals: Vec<ConditionalFrame<'a>>,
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
    /// state. Spans opening in a `#`/`%dnl` comment or at
    /// or after the top-level `%changelog` do not count.
    pub macro_depth: usize,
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
    /// yielded. The tag's [`TagLine::value`] is the full
    /// remainder; the judged first-token file value is
    /// [`crate::spec::numbered_tag_definition`] over the
    /// line's text, and on top-level lines the two agree on
    /// which lines are definitions. Filter on
    /// [`SpecLine::in_preamble`] for the definitions rpm
    /// reads.
    pub fn numbered_tags(&self, name: &str) -> impl Iterator<Item = (&SpecLine<'a>, &TagLine<'a>)> {
        self.tags().filter(move |(line, tag)| {
            line.macro_depth == 0 && tag.qualifier.is_none() && tag.is(name)
        })
    }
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

    // A span opening in a `#`/`%dnl` comment is raw text,
    // not a macro body covering later lines. The opening
    // line of every span is found by sweeping lines and
    // spans once, both sorted by offset.
    let comment_line: Vec<bool> = raw
        .iter()
        .map(|range| {
            let line = &text[range.start..range.end];
            line.trim_start().starts_with('#')
                || first_token(line).is_some_and(|(token, _)| {
                    ParserDirectiveKind::classify(token) == Some(ParserDirectiveKind::Dnl)
                })
        })
        .collect();
    let mut counted: Vec<bool> = Vec::with_capacity(spans.len());
    let mut opening_line = 0;
    for span in &spans {
        while opening_line + 1 < raw.len() && raw[opening_line + 1].start <= span.span.start {
            opening_line += 1;
        }
        counted.push(!raw.is_empty() && !comment_line[opening_line]);
    }

    // The top-level `%changelog`: the first changelog token
    // no counted span covers. A `%changelog` inside a macro
    // body is body text and stops nothing; spans opening at
    // or after the real one are changelog prose and cover
    // nothing either.
    let preliminary = covering_depths(&raw, &spans, &counted);
    let changelog_at = raw
        .iter()
        .zip(&preliminary)
        .find(|(range, depth)| {
            **depth == 0
                && first_token(&text[range.start..range.end]).is_some_and(|(token, _)| {
                    SectionKind::classify(token) == Some(SectionKind::Changelog)
                })
        })
        .map(|(range, _)| range.start);
    if let Some(at) = changelog_at {
        for (span, counts) in spans.iter().zip(&mut counted) {
            *counts = *counts && span.span.start < at;
        }
    }
    let depths = covering_depths(&raw, &spans, &counted);

    let mut lines: Vec<SpecLine<'_>> = Vec::with_capacity(raw.len());
    let mut comment_blocks: Vec<CommentBlock> = Vec::new();
    let mut section: Option<SectionContext> = None;
    let mut conditionals: Vec<ConditionalFrame<'_>> = Vec::new();
    let mut in_changelog = false;
    for (index, range) in raw.iter().enumerate() {
        let number = index + 1;
        let line_text = &text[range.start..range.end];
        let trimmed = line_text.trim_start();
        let indent = line_text.len() - trimmed.len();
        let macro_depth = depths[index];
        // Only a top-level line mutates context: a
        // macro-body line keeps its shape kind and leaves
        // section, conditional, changelog, and comment-block
        // state exactly as the body found it.
        let top_level = macro_depth == 0;

        let mut comment_block = None;
        let mut conditional_issue = None;
        let kind = if trimmed.is_empty() {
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
            } else if let Some(kind) = ConditionalKind::classify(token) {
                if top_level {
                    if kind.is_opener() {
                        conditionals.push(ConditionalFrame {
                            kind,
                            line: number,
                            expression: args,
                            branch_kind: kind,
                            branch_line: number,
                            branch_expression: args,
                        });
                    } else if kind.is_branch() {
                        match conditionals.last_mut() {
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
                                frame.branch_kind = kind;
                                frame.branch_line = number;
                                frame.branch_expression = args;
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
                    expression: args,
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
                    token,
                    token_span,
                    args,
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
            conditionals.pop();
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
        });
    }

    SpecDocument {
        text,
        lines,
        comment_blocks,
        macro_spans: spans,
        unclosed_conditionals: conditionals,
    }
}

/// Macro depth of every raw line: counted spans that opened
/// before the line and still cover its start. One sweep —
/// span starts arrive sorted, span ends are sorted once —
/// so the cost is linearithmic in spans, never lines ×
/// spans.
fn covering_depths(raw: &[Range<usize>], spans: &[MacroSpan], counted: &[bool]) -> Vec<usize> {
    let starts: Vec<usize> = spans
        .iter()
        .zip(counted)
        .filter(|(_, counts)| **counts)
        .map(|(span, _)| span.span.start)
        .collect();
    let mut ends: Vec<usize> = spans
        .iter()
        .zip(counted)
        .filter(|(_, counts)| **counts)
        .map(|(span, _)| span.span.end)
        .collect();
    ends.sort_unstable();
    let mut depths = Vec::with_capacity(raw.len());
    let mut started = 0;
    let mut ended = 0;
    for range in raw {
        while started < starts.len() && starts[started] < range.start {
            started += 1;
        }
        while ended < ends.len() && ends[ended] <= range.start {
            ended += 1;
        }
        depths.push(started - ended);
    }
    depths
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

/// Read a tag-shaped line, or `None` when the line is not
/// one: optional indentation, a name, an optional number and
/// attached macro suffix, an optional immediate qualifier,
/// optional whitespace, the colon, and the value. The shapes
/// [`crate::spec::numbered_tag_definition`] accepts for
/// `Source:`/`Patch:` are tag shapes here too, and junk
/// between the name and the colon (`Patch 1:`, `Patchfoo:` is
/// its own tag name, `FOO=bar:`) is not a tag.
fn parse_tag(line: &str, line_start: usize) -> Option<TagLine<'_>> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    let bytes = trimmed.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let name_len = bytes
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
        .count();
    // Trailing digits of the name run are the number, not
    // part of the name: `Source0` is Source number 0, while
    // `BuildRequires` carries no number. A name that is all
    // letters then digits splits at the first digit; a digit
    // inside the letters (`Foo1Bar`) stays name text.
    let name_run = &trimmed[..name_len];
    let digit_at = name_run
        .bytes()
        .position(|b| b.is_ascii_digit())
        .filter(|at| name_run[*at..].bytes().all(|b| b.is_ascii_digit()));
    let (name, digits) = match digit_at {
        Some(at) => (&name_run[..at], &name_run[at..]),
        None => (name_run, ""),
    };
    let mut rest = &trimmed[name_len..];
    let mut macro_number = false;
    while let Some(after) = rest.strip_prefix('%') {
        if after.starts_with(['{', '(']) {
            // The attached macro must close on the line; an
            // unterminated suffix is not a tag shape.
            let span = macro_spans(rest).into_iter().next()?;
            if span.span.start != 0 || !span.closed {
                return None;
            }
            rest = &rest[span.span.end..];
        } else {
            let bare_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if bare_len == 0 {
                return None;
            }
            rest = &after[bare_len..];
        }
        macro_number = true;
    }
    let mut qualifier = None;
    if let Some(after) = rest.strip_prefix('(') {
        let close = after.find(')')?;
        let inside = &after[..close];
        if inside.is_empty()
            || !inside
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b',' || b == b'_')
        {
            return None;
        }
        qualifier = Some(inside);
        rest = &after[close + 1..];
    }
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let value = after_colon.trim();
    // The value is the trimmed suffix of the line, so it ends
    // where the trimmed line ends (an empty value is an empty
    // span there).
    let value_at = line_start + line.trim_end().len() - value.len();
    Some(TagLine {
        name,
        name_span: line_start + indent..line_start + indent + name.len(),
        number: if macro_number {
            TagNumber::Macro
        } else if digits.is_empty() {
            TagNumber::Bare
        } else {
            TagNumber::Numbered(digits)
        },
        qualifier,
        value,
        value_span: value_at..value_at + value.len(),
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
        // A balanced quote in a shell construct on a macro
        // body line is body shell state.
        let text = "%define body %{expand:\necho $(echo '}')\n}\nName: foo\n";
        let doc = parse_document(text);
        assert_eq!(doc.line(4).expect("line").macro_depth, 0);
        assert!(doc.line(4).expect("line").in_preamble());
        // A macro opener inside a straddling quote segment
        // is live nested macro text.
        let text = "%{expand:echo '%{x}'}";
        let spans = macro_spans(text);
        assert_eq!(spans.len(), 2, "{spans:?}");
        assert!(spans.iter().all(|span| span.closed), "{spans:?}");
        assert_eq!(spans[0].text(text), text);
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
        let doc = parse_document("# one\n%DNL two\n# three\n\n%dnl four\nName: foo\n");
        assert_eq!(doc.comment_blocks.len(), 2);
        assert_eq!(doc.comment_blocks[0].last_line, 3);
        assert_eq!(doc.comment_blocks[1].first_line, 5);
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
}
