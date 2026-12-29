//! XML document editing and scanning for the small documents geectl
//! rewrites in place — a package `_meta`, a project `_meta`, and a
//! `_link` — and for OBS response parsing.
//!
//! Tokenizing is `quick-xml`'s job: its event reader scans tags,
//! attributes, comments, processing instructions, CDATA sections,
//! and entity references. What stays here is the domain policy over
//! those events: raw-span preservation (an edit never drops or
//! reformats a part of the document it does not understand, so
//! unknown elements survive verbatim, attribute order and quoting
//! included), the blank-attribute rule, the modeled-child stray-text
//! gate, and fail-closed refusal of malformed input.
//!
//! The reader is configured for the leniency OBS responses have
//! always been read with: a bare `&` is text, an unmatched close tag
//! is an event the policy judges, and end-tag names are matched by
//! the stack policy here, not the reader. A bare `<` in element text
//! (a `_service` parameter value, a title) is text too: the library
//! scans it as a tag, the name check refuses the name, and the scan
//! resumes past the `<` as character data.
//!
//! The shared walk classifies every `<` once, and each consumer
//! judges the class in its own terms — the policy split the
//! hand-rolled scanner had. A terminated `<!...>` construct that is
//! neither a comment, a CDATA section, nor a DOCTYPE is opaque
//! markup: the descendant and child searches skip it and keep
//! scanning, so an element after it is never silently dropped; the
//! stray-text gate rejects only a modeled tag hidden inside it; a
//! declaration or DOCTYPE is stricter (the gate and the document
//! parser refuse it). Inside an element's raw span, markup and
//! bare-`<` fragments (`</ b`, `<!-`, `<![CDATA` with no bracket)
//! are character data the span preserves verbatim, while a direct
//! child of the root is judged strictly. A close tag's name is its
//! first name token and junk after it up to `>` is ignored
//! (`</b junk>` closes `b`), and a tag whose last unquoted token
//! is a slash is an empty element however the slash is spaced or
//! repeated (`<b / >`, `<b//>`): one rule for every scan, instead
//! of one shape erroring and the next silently vanishing. A name
//! token abutting a non-ASCII character is a longer, invalid name
//! (`<titleé/>`, `</päcke>`), never the ASCII prefix
//! element, in the empty and close-tag shapes exactly as in the
//! non-empty shape. The descendant search fails on a malformed
//! tag that names the searched element (a construct, element, or
//! close tag inside its tag, a non-XML-whitespace separator, junk
//! abutting its name) instead of silently dropping it, matching
//! the child search, the gate, and the document parser; malformed
//! content naming some other element is still skipped, so the
//! element interrupting another element's tag is still found. A
//! `<!...>` span whose bracket or quote section never closes
//! properly is still markup when its `>` comes before any `<` of
//! its own (`<!FOO don't>`, `<!FOO [x>`), and a span carrying a
//! nested construct that terminates as one is markup whole or
//! truncated at that construct (`<![INCLUDE[ <!FOO [x ]]>`), so
//! the classification does not flip between consumers; a
//! construct that never terminates as markup at all is a bare
//! fragment everywhere.
//!
//! Attribute recovery is bounded to the malformations OBS output
//! plausibly carries: duplicate attributes, non-XML whitespace
//! separators, whitespace around `=`, unquoted or missing values,
//! bare names, nameless `=name` and orphan values, stray
//! punctuation or quoted tokens, a quoted token dangling off a
//! bare or malformed occurrence, an assignment abutting the
//! previous occurrence, and an unclosed or crossing quote ending
//! the scan. Arbitrary hostile shapes beyond those are not
//! recovered: any attribute-region token no occurrence span
//! covers is listed as unrecovered for the gate, a document whose
//! root carries one refuses to parse, and root attribute edits
//! refuse rather than append a duplicate, promote an unseen
//! remainder, or delete around it. Fail closed, never silently
//! wrong edit.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use quick_xml::Reader;
use quick_xml::escape::{EscapeError, resolve_xml_entity};
use quick_xml::events::{BytesEnd, BytesStart, Event};

use crate::error::{ErrorKind, GeectlError};

/// A parsed XML document: the root open tag plus its child entries
/// as raw text, in document order.
///
/// Text between elements (usually just whitespace) and comments are
/// kept verbatim as opaque entries, so rendering an untouched
/// document reproduces it — except the `<?xml...?>` prolog, which
/// `parse` drops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XmlDoc {
    /// The root open tag without its closing `>` and without a
    /// trailing `/` for a self-closing root, e.g.
    /// `<package name="foo" project="bar"`.
    root_open: String,
    /// The root element name, e.g. `package`.
    root_name: String,
    /// The child entries, in document order.
    children: Vec<XmlEntry>,
    /// True when the root was self-closing (`<link .../>`): there are
    /// no children and no close tag.
    self_closing: bool,
}

/// One child of an [`XmlDoc`]: a complete element, or an opaque chunk
/// (a comment, a processing instruction, a CDATA section, text), kept
/// as its raw source text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct XmlEntry {
    /// The element name, or None for an opaque chunk.
    name: Option<String>,
    /// The raw source text of the entry.
    raw: String,
    /// True for character data, which merges with adjacent text.
    text: bool,
}

/// True when `name` is a name this layer accepts for an element or
/// attribute: ASCII alphanumerics plus `_`, `-`, `.`, `:`, starting
/// with an alphabetic, `_`, or `:`. The documents geectl edits use
/// plain names (`package`, `devel`, `build`); anything else — a bare
/// `<` scanned as a tag, an empty name — is malformed, not a name.
fn is_valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || matches!(c, '_' | ':') => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

/// Quote state for the scans that judge tag text character by
/// character: a quoted section opens at a token start (a stray
/// quoted token, a value after whitespace), after a stray
/// punctuation run (`/'a <b>'`), or directly after `=` with no
/// quote earlier in the segment since the last section or token
/// boundary — the same rule `token_scan` segments by.
/// An apostrophe in an unquoted token (`a=don't`) opens nothing,
/// and neither do the later quotes of garbage carrying a `="`
/// sequence (`"a="junk"b="junk`) or an in-word quote before `=`
/// (`bad'a='junk`): judging those by the preceding `=` alone
/// opened a section at the garbage's closing quote and hid a
/// following construct, marker, or tag boundary from every scan
/// sharing the rule, so an attribute after a construct that
/// followed garbage was lost while the same construct without
/// the garbage listed and resumed. A `<` or `>` inside a section
/// is quoted text, stray token or value alike.
struct QuoteTracker {
    quote: Option<char>,
    prev_non_ws: Option<char>,
    segment_has_quote: bool,
    segment_punct_only: bool,
    at_token_start: bool,
}

impl QuoteTracker {
    fn new() -> Self {
        Self {
            quote: None,
            prev_non_ws: None,
            segment_has_quote: false,
            segment_punct_only: true,
            at_token_start: true,
        }
    }

    fn in_quote(&self) -> bool {
        self.quote.is_some()
    }

    /// Feed one character. Callers judge a boundary character
    /// (`<`, `>`, a marker) before feeding it, while
    /// `in_quote` still describes the text before it.
    fn feed(&mut self, c: char) {
        if let Some(q) = self.quote {
            if c == q {
                self.quote = None;
                self.segment_has_quote = false;
                self.segment_punct_only = true;
                self.at_token_start = false;
                self.prev_non_ws = Some(c);
            }
            return;
        }
        if c.is_whitespace() {
            self.at_token_start = true;
            self.segment_has_quote = false;
            self.segment_punct_only = true;
            return;
        }
        if matches!(c, '\'' | '"') {
            // A quote after a stray punctuation run (`/'a <b>'`)
            // starts that run's quoted token; a slash inside a
            // word (`bad/'a'`) starts nothing.
            if self.at_token_start
                || (matches!(self.prev_non_ws, Some('=' | '/'))
                    && !self.segment_has_quote
                    && (self.prev_non_ws == Some('=') || self.segment_punct_only))
            {
                self.quote = Some(c);
            } else {
                self.segment_has_quote = true;
            }
            self.segment_punct_only = false;
        } else if c == '>' {
            self.at_token_start = true;
            self.segment_has_quote = false;
            self.segment_punct_only = true;
            self.prev_non_ws = Some(c);
            return;
        } else if !matches!(c, '/' | '=') {
            self.segment_punct_only = false;
        }
        self.at_token_start = false;
        self.prev_non_ws = Some(c);
    }
}

/// The index of the first `<` at or after `from` in `text` that is
/// not inside a quoted section, if any.
fn bare_lt_index(text: &str, from: usize) -> Option<usize> {
    let mut tracker = QuoteTracker::new();
    for (at, c) in text.char_indices() {
        if c == '<' && at >= from && !tracker.in_quote() {
            return Some(at);
        }
        tracker.feed(c);
    }
    None
}

/// True when a tag's raw content holds a `<` outside a quoted
/// attribute value. The library scans such a span as one tag, but
/// the `>` that ended it belongs to a later construct (`<b c</a>`):
/// it is bare text, not a tag. A `<` inside quotes is a value.
fn tag_has_bare_lt(content: &str) -> bool {
    bare_lt_index(content, 0).is_some()
}

/// True when `c` can start a name this layer accepts.
fn is_name_start_char(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '_' | ':')
}

/// The length of the name token at the start of `text`: ASCII
/// alphanumerics plus `_`, `-`, `.`, `:`.
fn name_token_len(text: &str) -> usize {
    text.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
        .unwrap_or(text.len())
}

/// True when `c` abutting a name token makes the name longer
/// than the token: a non-ASCII, non-whitespace character
/// (`titleé`, `päcke`, a combining mark). The name is then a
/// different, invalid name, never the ASCII prefix element.
fn is_name_continuation(c: char) -> bool {
    !c.is_ascii() && !c.is_whitespace()
}

/// The length of the whole name run at the start of `text`: the
/// ASCII name token plus any non-ASCII continuation, so a gate
/// listing reads `<titleé`, never the modeled prefix `<title`.
fn name_run_len(text: &str) -> usize {
    text.char_indices()
        .find(|(_, c)| {
            !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':') || is_name_continuation(*c))
        })
        .map(|(at, _)| at)
        .unwrap_or(text.len())
}

/// True when the tag at `at` (its `<`) purports to be element
/// `name` but is malformed: the name token is exactly `name`
/// and what abuts it is a separator or junk (whitespace of any
/// kind, `=`, `?`, a quote), not a name continuation that
/// would make it a longer, different name.
fn purported_element(inner: &str, at: usize, name: &str) -> bool {
    let Some(after) = inner.get(at + 1..).and_then(|rest| rest.strip_prefix(name)) else {
        return false;
    };
    match after.chars().next() {
        Some(c) => {
            !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
                && !is_name_continuation(c)
        }
        None => true,
    }
}

/// One direct scan of the `<!...>` markup construct at `at`:
/// where it ends, where the proper scan stopped, and whether
/// it terminated properly as markup.
struct MarkupScan {
    /// Just past the construct's closing `>`, or None when it
    /// is a bare fragment.
    end: Option<usize>,
    /// Where the proper scan stopped: the closing `>`, the
    /// `<` that aborted it, or the end of input.
    scan_end: usize,
    /// True when a bracket or quote section closed properly
    /// and the construct ended at its own `>`.
    proper: bool,
}

/// The fallback end of a markup construct whose bracket or
/// quote section never closes properly: a `<!...>` span whose
/// `>` comes before any `<` of its own is markup ending at
/// that `>` (`<!FOO don't>`, `<!FOO [x>`), so an apostrophe
/// or an unbalanced bracket does not flip the construct to
/// text in one consumer and markup in another. None when a
/// `<` comes first, and none when the span carries an
/// assignment or a closed quoted section
/// (`<!FOO [x name="last">` inside a tag): that span is
/// attribute text the attribute scan reads, not a declaration
/// swallowing the attributes after it. A span carrying a nested
/// construct is judged by the extension in [`markup_end`]
/// instead. Either way the classification is the shared walk's,
/// so no consumer flips.
fn markup_fallback_end(text: &str, at: usize) -> Option<usize> {
    let rel = text[at + 2..].find(['<', '>'])?;
    let pos = at + 2 + rel;
    if text.as_bytes()[pos] != b'>' {
        return None;
    }
    let span = &text[at + 2..pos];
    if span.contains('=') {
        return None;
    }
    let mut quote: Option<char> = None;
    for c in span.chars() {
        match quote {
            Some(q) if c == q => return None,
            Some(_) => {}
            None if matches!(c, '\'' | '"') => quote = Some(c),
            None => {}
        }
    }
    Some(pos + 1)
}

/// Scan the markup construct at `at` directly. A bracketed
/// section (`<![INCLUDE[...]]>`, `<!FOO [ <b> ]>`) runs to
/// the `>` after its matching `]`, and a quoted section may
/// carry `<` and `>`. A `<` outside brackets and quotes, or
/// the end of input, means the construct never terminates
/// properly; the fallback then judges the span's own shape.
fn markup_scan_direct(text: &str, at: usize) -> MarkupScan {
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    for (rel, c) in text[at + 2..].char_indices() {
        let pos = at + 2 + rel;
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '[' => depth += 1,
                ']' => depth = depth.saturating_sub(1),
                '>' if depth == 0 => {
                    return MarkupScan {
                        end: Some(pos + 1),
                        scan_end: pos + 1,
                        proper: true,
                    };
                }
                '<' if depth == 0 => {
                    return MarkupScan {
                        end: markup_fallback_end(text, at),
                        scan_end: pos,
                        proper: false,
                    };
                }
                _ => {}
            },
        }
    }
    MarkupScan {
        end: markup_fallback_end(text, at),
        scan_end: text.len(),
        proper: false,
    }
}

/// One unquoted `<` or `>` in a markup scan profile, with the
/// end of the last position before it whose bracket depth was
/// lower than the depth at the boundary itself, plus one
/// (zero when there is none). A later construct starting at
/// `at` reaches this boundary at relative depth zero exactly
/// when that value is at most `at + 2`: its depth at the
/// boundary is then the minimum since its own start, which
/// the saturating bracket walk reads as zero.
struct MarkupBoundary {
    pos: u32,
    prev_lower_plus1: u32,
    is_gt: bool,
}

/// The boundary profile of one markup scan trajectory: every
/// unquoted `<` and `>` with its record-low fact, indexed by
/// a segment tree over the fact so the first boundary a later
/// construct reaches is one search, not a rescan.
struct MarkupProfile {
    events: Vec<MarkupBoundary>,
    seg: Vec<u32>,
    seg_size: usize,
}

impl MarkupProfile {
    /// Simulate one scan trajectory over the cached region,
    /// starting in quote state `initial` at the region's
    /// construct opener. The trajectory a later construct
    /// follows is the one whose quote state is closed at its
    /// own opener: quote transitions are a permutation of the
    /// three states (closed, in `'`, in `"`), so exactly one
    /// trajectory is closed at any position, and from there
    /// its future is the later construct's own scan.
    fn build(
        text: &str,
        region_start: usize,
        region_end: usize,
        initial: Option<char>,
        mut quote_positions: Option<&mut Vec<u32>>,
    ) -> Self {
        let start = region_start + 2;
        let end = if region_end < text.len() {
            region_end + 1
        } else {
            region_end
        };
        let mut quote = initial;
        let mut depth = 0usize;
        // Closed segments of constant depth, as (depth, end
        // exclusive) with strictly increasing depth: a segment
        // a later lower-or-equal segment follows can never be
        // the last lower position again.
        let mut closed: Vec<(usize, usize)> = Vec::new();
        let mut events = Vec::new();
        for (rel, c) in text[start..end].char_indices() {
            let pos = start + rel;
            if matches!(c, '\'' | '"')
                && let Some(positions) = quote_positions.as_deref_mut()
            {
                positions.push(pos as u32);
            }
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                }
                continue;
            }
            match c {
                '\'' | '"' => quote = Some(c),
                '[' | ']' => {
                    let next = if c == '[' {
                        depth + 1
                    } else {
                        depth.saturating_sub(1)
                    };
                    if next != depth {
                        while closed.last().is_some_and(|&(d, _)| d >= depth) {
                            closed.pop();
                        }
                        closed.push((depth, pos + 1));
                        depth = next;
                    }
                }
                '<' | '>' => {
                    let lower = closed.partition_point(|&(d, _)| d < depth);
                    let prev_lower_plus1 = if lower == 0 {
                        0
                    } else {
                        closed[lower - 1].1 as u32
                    };
                    events.push(MarkupBoundary {
                        pos: pos as u32,
                        prev_lower_plus1,
                        is_gt: c == '>',
                    });
                }
                _ => {}
            }
        }
        let seg_size = events.len().next_power_of_two().max(1);
        let mut seg = vec![u32::MAX; 2 * seg_size];
        for (index, event) in events.iter().enumerate() {
            seg[seg_size + index] = event.prev_lower_plus1;
        }
        for index in (1..seg_size).rev() {
            seg[index] = seg[2 * index].min(seg[2 * index + 1]);
        }
        MarkupProfile {
            events,
            seg,
            seg_size,
        }
    }

    /// The first boundary at or after `from` whose record-low
    /// fact is at most `threshold`: the boundary a construct
    /// starting at `threshold - 2` reaches first.
    fn first_boundary(&self, from: usize, threshold: u32) -> Option<&MarkupBoundary> {
        let start = self
            .events
            .partition_point(|event| (event.pos as usize) < from);
        fn search(
            profile: &MarkupProfile,
            node: usize,
            lo: usize,
            hi: usize,
            start: usize,
            threshold: u32,
        ) -> Option<usize> {
            if hi <= start || profile.seg[node] > threshold {
                return None;
            }
            if hi - lo == 1 {
                return Some(lo);
            }
            let mid = (lo + hi) / 2;
            search(profile, 2 * node, lo, mid, start, threshold)
                .or_else(|| search(profile, 2 * node + 1, mid, hi, start, threshold))
        }
        let index = search(self, 1, 0, self.seg_size, start, threshold)?;
        self.events.get(index)
    }
}

/// The cached profile of a failed markup scan, answering
/// later constructs inside the scanned region without
/// rescanning it. Without it, unbalanced-bracket markup
/// repeated before an element (`<!FOO [x ` over and over)
/// rescans to the end of input from every construct: each
/// scan fails, the walk resumes past its `<` alone, and the
/// next construct rescans the rest — quadratic in a response
/// a server controls. With it, each construct inside the
/// region is one profile search, and a fresh scan only ever
/// starts past the previous region or extends it, so the
/// walk stays linear. The two hypothetical quote trajectories
/// build lazily, only when a construct actually follows one.
struct MarkupCache {
    region_start: usize,
    region_end: usize,
    profiles: [Option<MarkupProfile>; 3],
    /// Every quote character in the region, and the composed
    /// quote-state transition of the quotes before each one,
    /// so the trajectory closed at a later opener is one
    /// lookup. States are 0 closed, 1 in `'`, 2 in `"`.
    quote_positions: Vec<u32>,
    quote_prefix: Vec<[u8; 3]>,
}

impl MarkupCache {
    fn build(text: &str, at: usize, scan_end: usize) -> Self {
        let mut quote_positions = Vec::new();
        let profile = MarkupProfile::build(text, at, scan_end, None, Some(&mut quote_positions));
        let mut quote_prefix = vec![[0u8, 1, 2]];
        for &pos in &quote_positions {
            let code = if text.as_bytes()[pos as usize] == b'\'' {
                1
            } else {
                2
            };
            let prev = *quote_prefix.last().unwrap();
            quote_prefix.push(prev.map(|state| {
                if state == code {
                    0
                } else if state == 0 {
                    code
                } else {
                    state
                }
            }));
        }
        MarkupCache {
            region_start: at,
            region_end: scan_end,
            profiles: [Some(profile), None, None],
            quote_positions,
            quote_prefix,
        }
    }

    /// The construct end at `at` from the cached profile, as
    /// the outer option; None when the cache cannot answer
    /// (outside the region, or the construct's scan extends
    /// past it) and a fresh scan must judge.
    fn query(&mut self, text: &str, at: usize) -> Option<Option<usize>> {
        if at <= self.region_start || at >= self.region_end {
            return None;
        }
        let quotes = self
            .quote_positions
            .partition_point(|&pos| (pos as usize) < at + 2);
        let states = self.quote_prefix[quotes];
        let tracker = states.iter().position(|&state| state == 0)?;
        if self.profiles[tracker].is_none() {
            let initial = [None, Some('\''), Some('"')][tracker];
            self.profiles[tracker] = Some(MarkupProfile::build(
                text,
                self.region_start,
                self.region_end,
                initial,
                None,
            ));
        }
        let profile = self.profiles[tracker].as_ref().unwrap();
        match profile.first_boundary(at + 2, (at + 2) as u32) {
            Some(event) if event.is_gt => Some(Some(event.pos as usize + 1)),
            Some(_) => Some(markup_fallback_end(text, at)),
            None if self.region_end == text.len() => Some(markup_fallback_end(text, at)),
            None => None,
        }
    }
}

/// The shared state of one walk's (or one tag scan's) markup
/// classification: the failed-scan profile, the classified end
/// of every construct already judged in this text, and the
/// outcome of every trailing-sequence lookahead already made.
/// The memos are what keep the nested-construct extension in
/// [`markup_end`] linear: a construct inside a failed outer
/// span, or a sequence a parent lookahead already scanned, is
/// answered from the memo when the walk reaches it instead of
/// rescanning the suffix from every enclosing construct.
#[derive(Default)]
struct MarkupState {
    profile: Option<MarkupCache>,
    memo: HashMap<usize, Option<usize>>,
    /// Trailing-sequence lookaheads by scan offset, whether
    /// element units are included, and the quote state the scan
    /// starts in: the standalone `>` end it found, if any.
    sequence_memo: HashMap<(usize, bool, Option<char>), Option<usize>>,
}

/// The core markup end at `at`: the profile's answer when it
/// has one, else a direct scan, leaving a fresh profile behind
/// a long failed scan exactly as before. The nested-construct
/// extension in [`markup_end`] judges only a core failure, so
/// every proper and fallback classification is unchanged.
fn markup_core_end(state: &mut MarkupState, text: &str, at: usize) -> Option<usize> {
    if let Some(cached) = state.profile.as_mut()
        && let Some(answer) = cached.query(text, at)
    {
        return answer;
    }
    let scan = markup_scan_direct(text, at);
    if scan.proper {
        state.profile = None;
    } else if scan.scan_end - at > 512 && text.len() <= u32::MAX as usize {
        state.profile = Some(MarkupCache::build(text, at, scan.scan_end));
    }
    scan.end
}

/// What a nested `<` inside a markup span starts: a construct
/// with a direct terminator (a comment, a CDATA section, a
/// processing instruction), a markup or DOCTYPE construct
/// judged by [`markup_end`] itself, or an element, close, empty,
/// or invalid tag.
enum NestedUnit {
    Direct,
    Dependency,
    Element,
}

fn nested_unit(text: &str, at: usize) -> NestedUnit {
    let rest = &text[at..];
    if rest.starts_with("<!--") || rest.starts_with("<![CDATA[") || rest.starts_with("<?") {
        NestedUnit::Direct
    } else if rest.starts_with("<!") {
        NestedUnit::Dependency
    } else {
        NestedUnit::Element
    }
}

/// The end of a comment, CDATA section, or processing
/// instruction at `at`, memoized in the walk state: an
/// unterminated one inside a failed outer span is searched for
/// once, not once per enclosing construct.
fn direct_unit_end(state: &mut MarkupState, text: &str, at: usize) -> Option<usize> {
    if let Some(&answer) = state.memo.get(&at) {
        return answer;
    }
    let rest = &text[at..];
    let (opener, terminator) = if rest.starts_with("<!--") {
        (4, "-->")
    } else if rest.starts_with("<![CDATA[") {
        (9, "]]>")
    } else {
        (2, "?>")
    };
    let answer = rest[opener..]
        .find(terminator)
        .map(|rel| at + opener + rel + terminator.len());
    state.memo.insert(at, answer);
    answer
}

/// The end of an element, close, empty, or invalid tag at `at`:
/// its first unquoted `>`, when that comes before any other
/// `<`. A tag carrying a construct before its `>` is no unit.
fn element_unit_end(text: &str, at: usize) -> Option<usize> {
    match first_tag_boundary(&text[at..], 1) {
        Some((rel, '>')) => Some(at + rel + 1),
        _ => None,
    }
}

/// The first nested `<` in the markup span at `at`, with the
/// bracket depth and quote state there, or None when an
/// unquoted `>` comes first (the span's own terminator, which
/// the core scan already judged) or no nested `<` exists. A
/// `<` inside a quoted section that later closes is quoted
/// text and is skipped; one inside a quote that never closes
/// is the candidate, as in `<!FOO 'x <!BAR> >`, where the
/// nested construct is the only terminator the span has.
fn nested_candidate(text: &str, at: usize) -> Option<(usize, usize, Option<char>)> {
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut skipped: Option<(usize, usize, Option<char>)> = None;
    for (rel, c) in text[at + 2..].char_indices() {
        let pos = at + 2 + rel;
        if let Some(q) = quote {
            if c == q {
                quote = None;
                skipped = None;
            } else if c == '<' && skipped.is_none() {
                skipped = Some((pos, depth, Some(q)));
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            '>' => return None,
            '<' => return Some((pos, depth, None)),
            _ => {}
        }
    }
    skipped
}

/// One markup construct whose core scan failed, being judged
/// by the nested-construct extension: the nested unit it
/// carries, then a trailing-sequence lookahead for its own
/// standalone `>`. Frames form an explicit stack in
/// [`markup_end`], so a chain of nested constructs
/// (`<!A <!B <!C ...`) is heap depth, never call-stack depth.
struct MarkupFrame {
    at: usize,
    started: bool,
    /// The first nested unit is an element tag inside a
    /// bracketed section: the span is markup only when a
    /// standalone `>` terminates the sequence after it, since
    /// without one the element is real content after a bare
    /// fragment (`<!FOO [x <b>x</b>`), never hidden content.
    require_gt: bool,
    /// Element units belong to the trailing sequence: the
    /// first unit was an element, or it sat inside a bracketed
    /// section whose content is hidden whole.
    include_elements: bool,
    first_unit_end: Option<usize>,
    scan_pos: usize,
    trailing_quote: Option<char>,
    sequence_key: Option<(usize, bool, Option<char>)>,
    pending_first: bool,
    pending_result: Option<Option<usize>>,
}

enum FrameAction {
    Finish(Option<usize>),
    Depend(usize),
}

impl MarkupFrame {
    fn new(at: usize) -> Self {
        MarkupFrame {
            at,
            started: false,
            require_gt: false,
            include_elements: false,
            first_unit_end: None,
            scan_pos: at,
            trailing_quote: None,
            sequence_key: None,
            pending_first: false,
            pending_result: None,
        }
    }

    /// Finish the trailing-sequence lookahead: a standalone
    /// `>` makes the whole sequence the markup span; without
    /// one the span truncates at its first nested construct
    /// (the element after it is real), or is a bare fragment
    /// when the first unit was an element.
    fn finish_trailing(
        &mut self,
        state: &mut MarkupState,
        standalone_gt: Option<usize>,
    ) -> FrameAction {
        if let Some(key) = self.sequence_key {
            state.sequence_memo.insert(key, standalone_gt);
        }
        FrameAction::Finish(match standalone_gt {
            Some(end) => Some(end),
            None if self.require_gt => None,
            None => self.first_unit_end,
        })
    }

    fn advance(&mut self, state: &mut MarkupState, text: &str) -> FrameAction {
        if let Some(result) = self.pending_result.take() {
            if self.pending_first {
                match result {
                    // The nested construct is itself a bare
                    // fragment: so is the span carrying it, and
                    // the walk resumes inside it as before.
                    None => return FrameAction::Finish(None),
                    Some(end) => {
                        self.first_unit_end = Some(end);
                        self.scan_pos = end;
                    }
                }
            } else {
                match result {
                    None => return self.finish_trailing(state, None),
                    Some(end) => {
                        self.scan_pos = end;
                        self.trailing_quote = None;
                    }
                }
            }
        }
        if !self.started {
            self.started = true;
            let Some((inner, depth, quote)) = nested_candidate(text, self.at) else {
                return FrameAction::Finish(None);
            };
            self.include_elements = depth > 0;
            self.trailing_quote = quote;
            match nested_unit(text, inner) {
                NestedUnit::Direct => match direct_unit_end(state, text, inner) {
                    Some(end) => {
                        self.first_unit_end = Some(end);
                        self.scan_pos = end;
                    }
                    None => return FrameAction::Finish(None),
                },
                NestedUnit::Dependency => {
                    self.pending_first = true;
                    return FrameAction::Depend(inner);
                }
                NestedUnit::Element => {
                    // An element interrupting a declaration
                    // outside a bracketed section is a real
                    // element after a bare fragment, exactly as
                    // the core scan's abort judged it. Inside a
                    // section it is hidden content, but only a
                    // standalone `>` after it proves the section
                    // was a construct at all.
                    if depth == 0 {
                        return FrameAction::Finish(None);
                    }
                    match element_unit_end(text, inner) {
                        Some(end) => {
                            self.require_gt = true;
                            self.include_elements = true;
                            self.first_unit_end = Some(end);
                            self.scan_pos = end;
                        }
                        None => return FrameAction::Finish(None),
                    }
                }
            }
        }
        // The trailing-sequence lookahead: text and nested
        // units up to a standalone `>`, which terminates the
        // span whole, junk and further constructs included.
        if self.sequence_key.is_none() {
            self.sequence_key = Some((self.scan_pos, self.include_elements, self.trailing_quote));
        }
        loop {
            let key = (self.scan_pos, self.include_elements, self.trailing_quote);
            if let Some(&standalone_gt) = state.sequence_memo.get(&key) {
                return self.finish_trailing(state, standalone_gt);
            }
            let mut quote = self.trailing_quote;
            // The first `>` inside a quote section that never
            // closes is the span's terminator, as the fallback
            // judges an apostrophe span (`<!FOO 'x <!BAR> >`):
            // a quote that does close discards the candidate,
            // and the standalone `>` after it terminates. A
            // `<` earlier in the quote section makes the `>`
            // that construct's own, never a candidate.
            let mut quote_gt = None;
            let mut quote_lt = false;
            let mut unit_at = None;
            for (rel, c) in text[self.scan_pos..].char_indices() {
                let pos = self.scan_pos + rel;
                if let Some(q) = quote {
                    if c == q {
                        quote = None;
                        quote_gt = None;
                        quote_lt = false;
                    } else if c == '<' && quote_gt.is_none() {
                        quote_lt = true;
                    } else if c == '>' && quote_gt.is_none() && !quote_lt {
                        quote_gt = Some(pos + 1);
                    }
                    continue;
                }
                match c {
                    '\'' | '"' => quote = Some(c),
                    // An assignment in the trailing text is
                    // attribute text after the construct, not
                    // declaration content: inside a tag the
                    // standalone `>` after it is the tag's own
                    // close, and swallowing the assignment
                    // would lose the attribute the fallback
                    // exception exists to keep. The span
                    // truncates at its nested construct and the
                    // assignment reads (or strays) separately.
                    '=' => return self.finish_trailing(state, None),
                    '>' => return self.finish_trailing(state, Some(pos + 1)),
                    '<' => {
                        unit_at = Some(pos);
                        break;
                    }
                    _ => {}
                }
            }
            let Some(pos) = unit_at else {
                return self.finish_trailing(state, quote_gt);
            };
            match nested_unit(text, pos) {
                NestedUnit::Direct => match direct_unit_end(state, text, pos) {
                    Some(end) => {
                        self.scan_pos = end;
                        self.trailing_quote = None;
                    }
                    None => return self.finish_trailing(state, None),
                },
                NestedUnit::Dependency => {
                    self.pending_first = false;
                    self.trailing_quote = None;
                    return FrameAction::Depend(pos);
                }
                NestedUnit::Element => {
                    if !self.include_elements {
                        return self.finish_trailing(state, None);
                    }
                    match element_unit_end(text, pos) {
                        Some(end) => {
                            self.scan_pos = end;
                            self.trailing_quote = None;
                        }
                        None => return self.finish_trailing(state, None),
                    }
                }
            }
        }
    }
}

/// The end of the markup construct at `at`, just past its
/// closing `>`, or None when it is a bare fragment. The core
/// scan judges the proper and fallback shapes; a core failure
/// carrying a nested construct that terminates as one is
/// markup truncated at that construct, extended whole to a
/// standalone `>` after it when one follows
/// (`<![INCLUDE[ <!FOO [x ]]>`, `<!FOO <!BAR> >`,
/// `<![INCLUDE[ <!-- [ --> ]]>`): the nested construct's own
/// bracket or quote no longer flips the outer span to stray
/// text at the gate while the searches skip it and the parser
/// refuses it as markup. An element inside a bracketed
/// section is hidden the same way when a standalone `>`
/// terminates the span (`<![INCLUDE[ <b a=[> ]]>`); without
/// one, and everywhere outside a section, the element is real
/// and the span stays the bare fragment it was. Every
/// construct is classified once per walk and memoized, and
/// trailing-sequence lookaheads are memoized by offset, so
/// nested and repeated constructs stay linear.
fn markup_end(state: &mut MarkupState, text: &str, at: usize) -> Option<usize> {
    if let Some(&answer) = state.memo.get(&at) {
        return answer;
    }
    if let Some(end) = markup_core_end(state, text, at) {
        state.memo.insert(at, Some(end));
        return Some(end);
    }
    let mut stack = vec![MarkupFrame::new(at)];
    loop {
        let action = stack.last_mut().unwrap().advance(state, text);
        match action {
            FrameAction::Finish(result) => {
                let frame = stack.pop().unwrap();
                state.memo.insert(frame.at, result);
                match stack.last_mut() {
                    None => return result,
                    Some(parent) => parent.pending_result = Some(result),
                }
            }
            FrameAction::Depend(inner) => {
                let immediate = match state.memo.get(&inner) {
                    Some(&answer) => Some(answer),
                    None => match markup_core_end(state, text, inner) {
                        Some(end) => {
                            state.memo.insert(inner, Some(end));
                            Some(Some(end))
                        }
                        None => None,
                    },
                };
                match immediate {
                    Some(result) => {
                        stack.last_mut().unwrap().pending_result = Some(result);
                    }
                    None => stack.push(MarkupFrame::new(inner)),
                }
            }
        }
    }
}

/// The first unquoted `<` or `>` in `rest` at or after `from`, as
/// its offset and the character, judged by the shared quote
/// rule so an apostrophe or garbage quote in a token hides
/// nothing. Scanning only to the next boundary is what keeps a
/// bare-`<` fragment linear: the classification never rescans to a
/// distant `>` the way resuming the library reader past each
/// failed tag did.
fn first_tag_boundary(rest: &str, from: usize) -> Option<(usize, char)> {
    let mut tracker = QuoteTracker::new();
    for c in rest[..from].chars() {
        tracker.feed(c);
    }
    for (at, c) in rest.char_indices().skip_while(|(at, _)| *at < from) {
        if matches!(c, '<' | '>') && !tracker.in_quote() {
            return Some((at, c));
        }
        tracker.feed(c);
    }
    None
}

/// What an unscannable construct at the start of `rest` is called
/// in an error message, so a refusal names the construct that
/// failed instead of a generic element.
fn unterminated_construct_name(rest: &str) -> &'static str {
    if rest.starts_with("<!--") {
        "unterminated comment"
    } else if rest.starts_with("<![CDATA[") {
        "unterminated CDATA section"
    } else if rest.starts_with("<?") {
        "unterminated processing instruction"
    } else if rest
        .get(2..9)
        .is_some_and(|word| word.eq_ignore_ascii_case("doctype"))
    {
        "unterminated DOCTYPE"
    } else {
        "unterminated element"
    }
}

/// One step of the shared walk: a library event, or a construct
/// the library cannot scan that this layer classifies itself.
/// Each consumer judges the class in its own terms (see the module
/// policy); the walk only guarantees the span and that the next
/// step starts after it — past the whole construct for markup, an
/// empty tag, and a junk-carrying close tag, and past the `<`
/// alone for a bare fragment or an invalid tag, so a consumer that
/// resumes there never loops and never rescans a distant `>`.
enum WalkEvent<'a> {
    Event(Event<'a>),
    /// A terminated `<!...>` construct that is neither a comment,
    /// a CDATA section, nor a DOCTYPE, as its whole span.
    Markup,
    /// A `<` that starts no construct: character data.
    BareLt,
    /// A tag-like span whose name is invalid or which carries a
    /// bare `<` before its `>`: the `>` belongs to a later
    /// construct, so the span is the `<` alone.
    InvalidTag,
    /// A tag with no name at all (`<>`, `< >`), as its whole span.
    EmptyTag,
}

/// An event walk over `xml` (or a fragment of it): each event with
/// its raw byte span. The reader never trims text, never matches end
/// names itself, and reports a bare `&` and an unmatched close tag
/// as events for the policy here to judge.
struct EventWalk<'a> {
    xml: &'a str,
    /// Offset of the slice the reader is scanning, for resuming past
    /// a construct that failed to scan.
    base: usize,
    reader: Reader<&'a [u8]>,
    /// The markup classification state: the failed-scan
    /// profile and the memos answering later constructs inside
    /// a scanned region without a rescan.
    markup_cache: MarkupState,
}

impl<'a> EventWalk<'a> {
    fn new(xml: &'a str) -> Self {
        Self::from_offset(xml, 0)
    }

    fn from_offset(xml: &'a str, mut base: usize) -> Self {
        // The library skips a byte-order mark at the start of its
        // slice without counting it in the buffer position, so a
        // walk that handed it one would report every span shifted
        // by its length. Strip it here, in the one place spans are
        // minted, so parse, render, and descendant spans agree.
        while xml
            .get(base..)
            .is_some_and(|rest| rest.starts_with('\u{feff}'))
        {
            base += '\u{feff}'.len_utf8();
        }
        let mut reader = Reader::from_str(&xml[base..]);
        let config = reader.config_mut();
        config.trim_text(false);
        config.check_end_names = false;
        config.allow_dangling_amp = true;
        config.allow_unmatched_ends = true;
        EventWalk {
            xml,
            base,
            reader,
            markup_cache: MarkupState::default(),
        }
    }

    /// Resume scanning at `offset`, past a construct that failed.
    fn resume_at(&mut self, offset: usize) {
        // The markup state is keyed by absolute offset in the
        // same input, so it survives the resume: dropping it
        // would rescan the region it already profiled.
        let cache = std::mem::take(&mut self.markup_cache);
        *self = Self::from_offset(self.xml, offset);
        self.markup_cache = cache;
    }

    /// The next event and its raw span, None at the end of input, or
    /// the offset of a construct the reader could not scan.
    fn next_event(&mut self) -> Option<Result<(usize, usize, WalkEvent<'a>), usize>> {
        let start = self.base + self.reader.buffer_position() as usize;
        let rest = &self.xml[start..];
        if rest.starts_with('<')
            && let Some((len, event)) = self.synthetic_event(start)
        {
            let end = start + len;
            self.resume_at(end);
            return Some(Ok((start, end, event)));
        }
        match self.reader.read_event() {
            Ok(Event::Eof) => None,
            Ok(event) => {
                let end = self.base + self.reader.buffer_position() as usize;
                let event = Self::normalize_tag_event(event, &self.xml[start..end]);
                Some(Ok((start, end, WalkEvent::Event(event))))
            }
            Err(_) => Some(Err(start)),
        }
    }

    /// The construct at the start of `rest` (its `<`) that this
    /// layer classifies itself, as its length and event, or None
    /// when the library reader scans it. Classifying here, before
    /// the reader, is what keeps the scans linear and consistent:
    /// the reader errors on non-DOCTYPE markup (dropping every
    /// element after it in a search that treats the error as the
    /// end), scans a bare-`<` fragment to a distant `>` on every
    /// resume (quadratic in a title full of `< `), and reads a
    /// junk-carrying close tag's name as the whole junk, so the
    /// element it closes never closes.
    fn synthetic_event(&mut self, start: usize) -> Option<(usize, WalkEvent<'a>)> {
        let rest: &'a str = &self.xml[start..];
        let after = &rest[1..];
        let Some(first) = after.chars().next() else {
            return Some((1, WalkEvent::BareLt));
        };
        match first {
            '!' => {
                // A comment, a CDATA section, and a DOCTYPE (the
                // library reads the word case-insensitively) are
                // the reader's; other markup is opaque here.
                if after.starts_with("!--")
                    || after.starts_with("![CDATA[")
                    || after
                        .get(1..8)
                        .is_some_and(|word| word.eq_ignore_ascii_case("doctype"))
                {
                    return None;
                }
                match markup_end(&mut self.markup_cache, self.xml, start) {
                    Some(end) => Some((end - start, WalkEvent::Markup)),
                    None => Some((1, WalkEvent::BareLt)),
                }
            }
            '?' => None,
            '/' => {
                let name_at = 2;
                let name_len = name_token_len(&rest[name_at..]);
                let name = &rest[name_at..name_at + name_len];
                // A non-ASCII character abutting the token makes
                // the name longer and invalid (`</päcke>`): it
                // closes nothing, and the strict consumers refuse
                // it as an invalid tag instead of reading the
                // ASCII prefix element's close.
                if rest[name_at + name_len..]
                    .chars()
                    .next()
                    .is_some_and(is_name_continuation)
                {
                    return Some((1, WalkEvent::InvalidTag));
                }
                if is_valid_name(name) {
                    return match first_tag_boundary(rest, name_at + name_len) {
                        Some((at, '>')) => {
                            let junk = &rest[name_at + name_len..at];
                            if xml_content_blank(junk) {
                                // A plain close tag: the reader's.
                                None
                            } else {
                                Some((at + 1, WalkEvent::Event(Event::End(BytesEnd::new(name)))))
                            }
                        }
                        _ => Some((1, WalkEvent::BareLt)),
                    };
                }
                // No name: `</>` and `</ >` close nothing, and any
                // other `</` fragment is character data.
                match first_tag_boundary(rest, name_at) {
                    Some((at, '>')) if xml_content_blank(&rest[name_at..at]) => {
                        Some((at + 1, WalkEvent::Event(Event::End(BytesEnd::new("")))))
                    }
                    _ => Some((1, WalkEvent::BareLt)),
                }
            }
            c if is_name_start_char(c) => {
                // A valid name whose tag carries a bare `<` before
                // its `>` is not a tag: the `>` belongs to a later
                // construct. Judging that from the boundary scan
                // alone keeps a title full of `<b ` linear.
                match first_tag_boundary(rest, 1) {
                    Some((_, '<')) => Some((1, WalkEvent::InvalidTag)),
                    _ => None,
                }
            }
            c if c.is_ascii_alphanumeric() || matches!(c, '-' | '.') => {
                // A name token with an invalid start (`<7devel>`):
                // the reader judges it when its `>` comes first;
                // a bare `<` or the end of input first is the
                // invalid-tag class, without a distant rescan.
                match first_tag_boundary(rest, 1) {
                    Some((_, '>')) => None,
                    _ => Some((1, WalkEvent::InvalidTag)),
                }
            }
            _ => {
                // No name at all: `<>` and `< >` are an empty tag;
                // anything else (`< b`, `<= b`, `<<`) is text.
                match first_tag_boundary(rest, 1) {
                    Some((at, '>')) if xml_content_blank(&rest[1..at]) => {
                        Some((at + 1, WalkEvent::EmptyTag))
                    }
                    _ => Some((1, WalkEvent::BareLt)),
                }
            }
        }
    }

    /// A start or empty tag event with this layer's name and
    /// empty-element rules applied. The library reads `<b//>` as
    /// an empty tag named `b/` and `<b / >` as a start tag, so one
    /// malformed shape was silently skipped and the other never
    /// closed; here a tag whose last unquoted token is a slash is
    /// an empty element however the slash is spaced or repeated,
    /// and a slash abutting the name (`<b/ x="1">`) is a stray
    /// token after the name, not part of it. The attribute text
    /// is carried over whole, so the attribute scan reads the
    /// same occurrences either way.
    fn normalize_tag_event(event: Event<'a>, span: &'a str) -> Event<'a> {
        let (start, empty) = match &event {
            Event::Start(start) => (start, false),
            Event::Empty(start) => (start, true),
            _ => return event,
        };
        let Some(content) = span
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
        else {
            return event;
        };
        let name_len = name_token_len(content);
        // The token is the whole name only when a separator or
        // the empty-element slash abuts it. Anything else — a
        // non-ASCII continuation (`<titleé/>`), junk (`<build?>`,
        // `<b=x>`) — makes a longer, invalid name the consumers
        // refuse or skip, never the ASCII prefix element the
        // rebuild below would mint. Whitespace of any kind
        // counts as the separator here so the spaced-slash
        // empty form (`<b\u{c}/>`) keeps its one rule; the
        // non-empty form separated the same way stays invalid
        // because no rebuild below applies to it.
        let boundary_ok = content[name_len..]
            .chars()
            .next()
            .is_some_and(|c| c.is_whitespace() || c == '/');
        if !is_valid_name(&content[..name_len]) || !boundary_ok {
            return event;
        }
        // The last unquoted, non-whitespace character: a slash
        // there is the empty-element slash, a slash inside a
        // quoted section (`name="a/"`) is quoted text.
        let mut tracker = QuoteTracker::new();
        let mut last: Option<(usize, char)> = None;
        for (at, c) in content.char_indices() {
            if !tracker.in_quote() && !c.is_whitespace() {
                last = Some((at, c));
            }
            tracker.feed(c);
        }
        let slash_empty = last.is_some_and(|(at, c)| c == '/' && at >= name_len);
        let name_differs = start.name().as_ref() != &content[..name_len];
        if slash_empty && !empty {
            Event::Empty(BytesStart::from_content(content, name_len))
        } else if name_differs && (empty || content[name_len..].starts_with('/')) {
            let rebuilt = BytesStart::from_content(content, name_len);
            if empty {
                Event::Empty(rebuilt)
            } else {
                Event::Start(rebuilt)
            }
        } else {
            event
        }
    }
}

/// Scan a tag starting at `start` (the `<`) to just past its closing
/// `>`, respecting quoted attribute values (a `>` inside quotes does
/// not end the tag). Returns the end index and whether the tag is
/// self-closing (its last unquoted token is a slash, however
/// spaced: `<b / >` and `<b//>` are self-closing). A markup
/// construct (`<!FOO bar>`) scans whole, never self-closing. None
/// when `start` is not at a construct — text, a bare `<`, an
/// invalid or empty tag — or the tag never closes: callers pass a
/// `<` they have already identified, and a non-construct start is
/// a refusal, not a scan to some later `>`.
pub(crate) fn scan_tag(xml: &str, start: usize) -> Option<(usize, bool)> {
    let mut walk = EventWalk::from_offset(xml, start);
    match walk.next_event()? {
        // An element tag scans only under a valid name: an
        // invalid-name tag (`<7>`, `<-b>`, `<b\u{c}>`,
        // `<päcke/>`) is a refusal, exactly as the searches
        // and the parser judge it, not a scan to its `>`.
        Ok((_, end, WalkEvent::Event(Event::Empty(open))))
            if is_valid_name(open.name().as_ref()) =>
        {
            Some((end, true))
        }
        Ok((_, end, WalkEvent::Event(Event::Start(open))))
            if is_valid_name(open.name().as_ref()) =>
        {
            Some((end, false))
        }
        Ok((_, end, WalkEvent::Event(Event::End(close))))
            if is_valid_name(close.name().as_ref()) =>
        {
            Some((end, false))
        }
        Ok((
            _,
            end,
            WalkEvent::Event(
                Event::Comment(_)
                | Event::PI(_)
                | Event::Decl(_)
                | Event::CData(_)
                | Event::DocType(_),
            ),
        ))
        | Ok((_, end, WalkEvent::Markup)) => Some((end, false)),
        _ => None,
    }
}

/// One attribute occurrence in a tag's text, as the library scans
/// it plus the recovery policy for malformed occurrences. Spans are
/// byte offsets in the caller's tag text.
struct AttrOccurrence {
    /// The attribute name as written. A slash-prefixed token keeps
    /// its slash (`/name`), and a stray token with no name of its
    /// own (slashes or `=` punctuation alone, a quoted token of
    /// any content) is its own occurrence: neither is the
    /// attribute, and
    /// listing it verbatim is what makes the unmodeled-content
    /// gate refuse it instead of reading it as the modeled
    /// attribute or dropping it silently.
    name: String,
    /// The value span, quotes stripped, for a well-formed
    /// occurrence; None for a malformed one (an unquoted or missing
    /// value, a bare name, an unclosed quote).
    value: Option<(usize, usize)>,
    /// The whole occurrence, including the XML whitespace before it
    /// when there is any, so removing it leaves a well-formed tag.
    span: (usize, usize),
    /// True when an `=` follows the name, and for a stray token,
    /// which the name listing must carry for the gate. A
    /// bare name with no `=` is not an attribute for the name
    /// listing, but it is still an occurrence an edit of that name
    /// removes.
    has_eq: bool,
    /// True when no recovered occurrence covers this token: a
    /// hostile shape outside the bounded recovery above, listed
    /// verbatim for the gate and refusing document parse and
    /// root attribute edits instead of being recovered.
    unrecovered: bool,
    /// True when this malformed occurrence ends the attribute
    /// scan (an unclosed or crossing quote): text after it
    /// belongs to a following construct and is never audited
    /// as this tag's attributes.
    terminal: bool,
}

/// True when `c` separates an attribute name from what precedes it:
/// whitespace (the XML four, plus the Unicode spaces a malformed
/// document may carry — the gate must still see the name after
/// them), a quote, or a tag bracket.
fn attr_name_delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, '=' | '\'' | '"' | '<' | '>' | '/')
}

/// The start of the attribute name ending at `end` in `text`,
/// scanning back over name characters. A directly preceding `/`
/// belongs to the token (`/name`).
fn attr_name_start(text: &str, end: usize) -> usize {
    let mut start = end;
    for (at, c) in text[..end].char_indices().rev() {
        if attr_name_delimiter(c) {
            break;
        }
        start = at;
    }
    if start > 0 && text.as_bytes()[start - 1] == b'/' {
        start -= 1;
    }
    start
}

/// Extend an occurrence span left over the whitespace before it,
/// stopping at `floor` (the caller's text inside the candidate
/// tag): removing the occurrence takes its separator with it —
/// a non-XML-whitespace separator (NBSP and friends) included, or
/// it would be left joining what remains — but never the
/// synthetic candidate prefix or a quote it abuts.
fn occurrence_start(text: &str, name_start: usize, floor: usize) -> usize {
    let mut start = name_start;
    while start > floor {
        let prev = text[..start].chars().last().unwrap();
        if !prev.is_whitespace() {
            break;
        }
        start -= prev.len_utf8();
    }
    start
}

/// The index of the first `<` in bare attribute text that is not
/// inside a quoted value: bare text ends where a child element
/// begins, so a recovery scan never reads a child's attributes as
/// the parent's, while a quoted `<` stays part of its value.
fn bare_attr_bound(tag: &str) -> usize {
    bare_lt_index(tag, 0).unwrap_or(tag.len())
}

/// Scan the attribute occurrences of a tag's text: the text may be
/// a whole element, an open tag with or without its brackets, or
/// bare attribute text (`name="foo" project="bar"`, optionally
/// preceded by the element name). The library tokenizes; the
/// policy here is recovery. A malformed occurrence (an unquoted or
/// missing value, a bare name) is recorded with its name — so the
/// unmodeled-content gate sees it and an edit of that name can
/// remove it — and never stops the scan: a later well-formed
/// occurrence of the same name is still found, including when the
/// malformed value position is itself the next attribute
/// (`name= name='good'`), which the library iterator consumes and
/// this scan retries from. An unclosed quote is repaired for the
/// scan so the attributes before it survive; the unclosed
/// occurrence itself reads as malformed, never as a value running
/// to the repair, and a quote closed only by a following
/// construct's quote ends the scan the same way, so recovery
/// never crosses into a child. A stray token between attributes
/// — slash/`=` punctuation alone or a quoted token of any
/// content, in any sequence or mixture — is a malformed
/// occurrence of its own, listed verbatim for the gate, and
/// removing either neighbor takes the whole consecutive run
/// along so no stray token survives unlisted. A quoted token
/// whose content ends in `=` with garbage abutting its closing
/// quote (`"a="junk`), dangling off a bare or malformed
/// occurrence, or carrying garbage after an assignment value,
/// shifts the iterator's pairing the same way, as do garbage
/// carrying a `="` sequence or an `=assignment` tail and an
/// in-word quote before `=`; the scan segments at the first
/// stray run or hostile occurrence and rescans the rest, so a
/// following attribute stays readable however the library
/// iterator would have paired the quotes or consumed the
/// punctuation. A crossing value carrying `<` that starts no
/// construct resyncs the same way; one carrying a construct
/// start still ends the scan, so a following construct's
/// attributes never leak. A construct inside the tag, outside
/// a quoted value — a comment, a processing instruction, a
/// CDATA section, other `<!...>` markup, or a bare `<` —
/// segments the scan the same
/// way: the construct is listed verbatim for the gate, attributes
/// inside it are never read, and attributes after it still are,
/// instead of every later attribute vanishing silently. A child
/// element or a closing tag ends the tag's attributes: it is
/// listed, and nothing after it is read as this tag's attribute.
fn scan_attributes(tag: &str) -> Vec<AttrOccurrence> {
    // A leading BOM is not attribute text: scan past it and shift
    // the spans back into the caller's coordinates.
    let stripped = tag.trim_start_matches('\u{feff}');
    if stripped.len() != tag.len() {
        let shift = tag.len() - stripped.len();
        let mut occurrences = scan_attributes(stripped);
        for occurrence in &mut occurrences {
            occurrence.span.0 += shift;
            occurrence.span.1 += shift;
            if let Some(value) = &mut occurrence.value {
                value.0 += shift;
                value.1 += shift;
            }
        }
        return occurrences;
    }
    let mut occurrences = Vec::new();
    let mut from = 0usize;
    // The markup state carries across boundaries in this tag,
    // so unbalanced-bracket markup repeated inside it answers
    // from the profile and memos instead of rescanning the tag
    // from every construct.
    let mut markup_cache = MarkupState::default();
    loop {
        let Some(boundary) = attr_boundary(tag, from, &mut markup_cache) else {
            for mut occurrence in scan_attributes_segment(&tag[from..]) {
                occurrence.span.0 += from;
                occurrence.span.1 += from;
                if let Some(value) = &mut occurrence.value {
                    value.0 += from;
                    value.1 += from;
                }
                occurrences.push(occurrence);
            }
            return occurrences;
        };
        for mut occurrence in scan_attributes_segment(&tag[from..boundary.at]) {
            occurrence.span.0 += from;
            occurrence.span.1 += from;
            if let Some(value) = &mut occurrence.value {
                value.0 += from;
                value.1 += from;
            }
            occurrences.push(occurrence);
        }
        if let Some(name) = boundary.name {
            occurrences.push(AttrOccurrence {
                name,
                value: None,
                span: (boundary.at, boundary.end),
                has_eq: true,
                unrecovered: false,
                terminal: false,
            });
        }
        if !boundary.resume {
            return occurrences;
        }
        from = boundary.end;
    }
}

/// One construct boundary inside a tag's text: where it starts,
/// where it ends, the verbatim opener listed for the gate, and
/// whether attribute text resumes after it. A comment, processing
/// instruction, CDATA section, markup construct, or bare `<`
/// resumes; a child element or closing tag does not — attributes
/// after one belong to that construct, never to this tag. A
/// construct after the tag's own closing `>` is not listed and
/// does not resume: the tag simply ended, and attributes after
/// its close are not its attributes.
struct AttrBoundary {
    at: usize,
    end: usize,
    name: Option<String>,
    resume: bool,
}

/// The first construct boundary in a tag's text at or after
/// `from`, if any: the first `<` outside a quoted section
/// that is not the tag's own opener. A `<` inside a quoted
/// section is quoted text, and a quote closed only by a
/// following construct's quote keeps that construct inside
/// the quote here, so the crossing-quote recovery in the
/// segment scan still judges it. Garbage before the construct
/// (`"a="junk <!-- c -->`) opens no section at its later
/// quotes, so the construct still segments and the attributes
/// after it still read. A child or close tag is listed under
/// its whole name run (`<titleé`, `</titleé`, `<7devel`),
/// never a modeled prefix, and ends the tag's attributes
/// whatever its name's validity: its attributes are never
/// this tag's.
fn attr_boundary(tag: &str, from: usize, markup_cache: &mut MarkupState) -> Option<AttrBoundary> {
    let mut tracker = QuoteTracker::new();
    let mut tag_closed = false;
    for (rel, c) in tag[from..].char_indices() {
        let at = from + rel;
        if !tracker.in_quote() {
            if c == '<' && !(at == 0 && tag[1..].starts_with(is_name_start_char)) {
                let rest = &tag[at..];
                if tag_closed {
                    return Some(AttrBoundary {
                        at,
                        end: at,
                        name: None,
                        resume: false,
                    });
                }
                let boundary = |end: usize, name: String, resume: bool| AttrBoundary {
                    at,
                    end,
                    name: Some(name),
                    resume,
                };
                if let Some(content) = rest.strip_prefix("<!--") {
                    let end = content
                        .find("-->")
                        .map(|rel| at + 4 + rel + 3)
                        .unwrap_or(tag.len());
                    return Some(boundary(end, "<!--".to_string(), true));
                }
                if let Some(content) = rest.strip_prefix("<![CDATA[") {
                    let end = content
                        .find("]]>")
                        .map(|rel| at + 9 + rel + 3)
                        .unwrap_or(tag.len());
                    return Some(boundary(end, "<![CDATA[".to_string(), true));
                }
                if let Some(content) = rest.strip_prefix("<?") {
                    let end = content
                        .find("?>")
                        .map(|rel| at + 2 + rel + 2)
                        .unwrap_or(tag.len());
                    return Some(boundary(end, "<?".to_string(), true));
                }
                if let Some(after) = rest.strip_prefix("<!") {
                    if let Some(end) = markup_end(markup_cache, tag, at) {
                        let run = name_run_len(after);
                        let name = if run > 0 {
                            rest[..2 + run].to_string()
                        } else {
                            rest[..3.min(rest.len())].to_string()
                        };
                        return Some(boundary(end, name, true));
                    }
                    return Some(boundary(at + 1, "<".to_string(), true));
                }
                if let Some(after) = rest.strip_prefix("</") {
                    let run = name_run_len(after);
                    if run > 0 {
                        return Some(boundary(
                            at + 2 + run,
                            format!("</{}", &after[..run]),
                            false,
                        ));
                    }
                    return Some(boundary(at + 1, "<".to_string(), true));
                }
                let run = name_run_len(&rest[1..]);
                if run > 0 {
                    return Some(boundary(
                        at + 1 + run,
                        format!("<{}", &rest[1..1 + run]),
                        false,
                    ));
                }
                return Some(boundary(at + 1, "<".to_string(), true));
            }
            if c == '>' {
                tag_closed = true;
            }
        }
        tracker.feed(c);
    }
    None
}

/// The bounded-recovery audit: attribute-region tokens in one
/// segment that no recovered occurrence span covers. Those are
/// hostile shapes outside the OBS-plausible malformations the
/// scan recovers; each lists as an unrecovered occurrence so the
/// gate sees it, and document parse and root edits refuse on it
/// instead of recovering further. The element name, whitespace,
/// the tag close, and a trailing self-closing slash are not
/// attribute text. A terminal occurrence (unclosed or crossing
/// quote) ends the audited region at its span: what follows
/// belongs to a following construct, never to this tag.
fn unrecovered_occurrences(tag: &str, occurrences: &[AttrOccurrence]) -> Vec<AttrOccurrence> {
    let start = if let Some(rest) = tag.strip_prefix('<') {
        rest.find(|c: char| c.is_whitespace() || matches!(c, '/' | '>' | '=' | '\'' | '"'))
            .map(|at| at + 1)
            .unwrap_or(tag.len())
    } else {
        0
    };
    let mut tracker = QuoteTracker::new();
    let mut end = tag.len();
    for (at, c) in tag.char_indices() {
        if c == '>' && !tracker.in_quote() {
            end = at;
            break;
        }
        tracker.feed(c);
    }
    if let Some(terminal) = occurrences.iter().find(|occurrence| occurrence.terminal) {
        end = end.min(terminal.span.1);
    }
    // A trailing self-closing slash is tag punctuation, however
    // spaced; a slash anywhere else is a stray token the scan
    // already lists.
    let mut region_end = end;
    loop {
        let trimmed = tag[start..region_end]
            .trim_end_matches(|c: char| c.is_whitespace())
            .len();
        region_end = start + trimmed;
        if tag[start..region_end].ends_with('/') {
            region_end -= 1;
        } else {
            break;
        }
    }
    let mut intervals: Vec<(usize, usize)> = occurrences
        .iter()
        .map(|occurrence| {
            (
                occurrence.span.0.clamp(start, region_end),
                occurrence.span.1.clamp(start, region_end),
            )
        })
        .filter(|(from, to)| from < to)
        .collect();
    intervals.sort_unstable();
    let mut gaps = Vec::new();
    let mut pos = start;
    for (from, to) in intervals {
        if from > pos {
            gaps.push((pos, from));
        }
        pos = pos.max(to);
    }
    if pos < region_end {
        gaps.push((pos, region_end));
    }
    let mut unrecovered = Vec::new();
    for (from, to) in gaps {
        let mut token_start: Option<usize> = None;
        for (rel, c) in tag[from..to].char_indices() {
            let at = from + rel;
            if c.is_whitespace() {
                if let Some(token) = token_start.take() {
                    unrecovered.push(unrecovered_token(tag, token, at, start));
                }
            } else if token_start.is_none() {
                token_start = Some(at);
            }
        }
        if let Some(token) = token_start {
            unrecovered.push(unrecovered_token(tag, token, to, start));
        }
    }
    unrecovered
}

/// One uncovered token as an unrecovered occurrence: a quoted
/// token verbatim, a punctuation-prefixed token under its whole
/// `=name`/`/name` form, an assignment under its name, a bare
/// token under itself with no `=`.
fn unrecovered_token(tag: &str, from: usize, to: usize, floor: usize) -> AttrOccurrence {
    let token = &tag[from..to];
    let (name, has_eq) = if token.starts_with(['\'', '"']) {
        (token.to_string(), true)
    } else {
        let punct = token.len() - token.trim_start_matches(['/', '=']).len();
        let rest = &token[punct..];
        let name_len = rest
            .find(|c: char| attr_name_delimiter(c))
            .unwrap_or(rest.len());
        if name_len == 0 {
            (token.to_string(), true)
        } else {
            (
                token[..punct + name_len].to_string(),
                punct > 0 || rest[name_len..].starts_with('='),
            )
        }
    };
    AttrOccurrence {
        name,
        value: None,
        span: (occurrence_start(tag, from, floor), to),
        has_eq,
        unrecovered: true,
        terminal: false,
    }
}

/// Scan one segment of a tag's text with no construct boundary in
/// it: a whole tag, an open tag, or bare attribute text.
fn scan_attributes_segment(tag: &str) -> Vec<AttrOccurrence> {
    let (candidate, offset, tag_len, synthetic_close, synthetic_suffix) = if tag.starts_with('<') {
        // Bound a whole-tag candidate at a bare `<` inside it: the
        // library scans `<entry name= <child .../>` as one tag and
        // its attribute iterator would read the child's attributes
        // as the parent's. The candidate ends where the child
        // begins; a quoted `<` stays part of its value.
        match bare_lt_index(tag, 1) {
            Some(at) => (format!("{}>", &tag[..at]), 0, at, true, 1),
            None => {
                let mut candidate = tag.to_string();
                // An empty-element candidate, not a start tag:
                // the library iterator recovers a
                // non-XML-whitespace separator after the element
                // name (`<x\u{a0}name='good'`, the root-open
                // form edits scan) only there. A tag already
                // ending in its own slash needs only the bracket
                // and keeps the synthetic-close reading of that
                // slash; an appended slash is the candidate's
                // self-closing slash, never a stray token.
                let (synthetic_close, synthetic_suffix) = if tag.ends_with('>') {
                    (false, 0)
                } else if tag
                    .trim_end_matches(|c: char| c.is_whitespace())
                    .ends_with('/')
                {
                    candidate.push('>');
                    (true, 1)
                } else {
                    candidate.push_str("/>");
                    (false, 2)
                };
                (candidate, 0, tag.len(), synthetic_close, synthetic_suffix)
            }
        }
    } else {
        let bound = bare_attr_bound(tag);
        (format!("<x {}>", &tag[..bound]), 3, bound, true, 1)
    };
    let mut occurrences = Vec::new();
    scan_candidate_attributes(
        &candidate,
        CandidateScan {
            offset,
            tag_len,
            depth: 0,
            repaired: false,
            synthetic_close,
            synthetic_suffix,
        },
        &mut occurrences,
    );
    // No occurrence may point past the caller's text: a span
    // or value reaching into synthetic candidate bytes clamps
    // to the edge, so an edit can never slice out of bounds.
    for occurrence in &mut occurrences {
        occurrence.span.0 = occurrence.span.0.min(tag_len);
        occurrence.span.1 = occurrence.span.1.min(tag_len);
        if let Some(value) = &mut occurrence.value {
            value.0 = value.0.min(tag_len);
            value.1 = value.1.min(tag_len);
        }
    }
    // Bounded recovery: whatever attribute-region token the
    // recovered occurrences do not cover is hostile text OBS
    // cannot emit. List it unrecovered for the gate; parse and
    // edits refuse on it rather than recovering further.
    let unrecovered = unrecovered_occurrences(tag, &occurrences);
    if !unrecovered.is_empty() {
        occurrences.extend(unrecovered);
        occurrences.sort_by_key(|occurrence| occurrence.span.0);
    }
    occurrences
}

/// How one candidate tag maps back to the caller's text and
/// what state the scan carries: `offset` is where the caller's
/// text starts inside the candidate, `tag_len` its length, so
/// synthetic candidate bytes never map into a span; `depth`
/// bounds the recovery retry and stray segmentation, each of
/// which starts strictly later in the tag; `repaired` marks a
/// candidate whose unclosed quote a repair closed;
/// `synthetic_close` marks a candidate whose final `>` the
/// caller appended; `synthetic_suffix` counts the candidate
/// bytes appended past the caller's text (`>` or `/>`), so a
/// suffix rescan never counts them as caller text.
#[derive(Clone, Copy)]
struct CandidateScan {
    offset: usize,
    tag_len: usize,
    depth: usize,
    repaired: bool,
    synthetic_close: bool,
    synthetic_suffix: usize,
}

/// Scan one candidate tag, appending occurrences in the caller's
/// coordinates.
fn scan_candidate_attributes(
    candidate: &str,
    scan: CandidateScan,
    occurrences: &mut Vec<AttrOccurrence>,
) {
    // An unclosed quote makes the whole tag unscannable as an
    // event. Repair it with the matching quote so the attributes
    // before it scan; the occurrence whose value runs into the
    // repair is malformed, not a value. `repaired` carries that
    // state in from a recovery retry's caller: the retry candidate
    // can scan clean only because the repair quote closed the
    // unclosed value, and the occurrence is still malformed.
    let mut walk = EventWalk::new(candidate);
    let start = match walk.next_event() {
        Some(Ok((_, _, WalkEvent::Event(Event::Start(start) | Event::Empty(start))))) => start,
        _ => {
            // The unclosed section quote, judged by the shared
            // rule (an apostrophe or garbage quote in a token
            // opens nothing); when no section quote is unclosed
            // the library still refuses the tag for a quote it
            // tracks naively, so fall back to its view for the
            // repair alone.
            let unclosed = |section_only: bool| {
                if section_only {
                    let mut tracker = QuoteTracker::new();
                    for c in candidate.chars() {
                        tracker.feed(c);
                    }
                    return tracker.quote;
                }
                let mut quote: Option<char> = None;
                for c in candidate.chars() {
                    match quote {
                        Some(q) => {
                            if c == q {
                                quote = None;
                            }
                        }
                        None => {
                            if matches!(c, '\'' | '"') {
                                quote = Some(c);
                            }
                        }
                    }
                }
                quote
            };
            let Some(q) = unclosed(true).or_else(|| unclosed(false)) else {
                return;
            };
            let mut fixed = candidate.to_string();
            fixed.push(q);
            fixed.push('>');
            let mut walk = EventWalk::new(&fixed);
            match walk.next_event() {
                Some(Ok((_, _, WalkEvent::Event(Event::Start(start) | Event::Empty(start))))) => {
                    return scan_attribute_list(
                        &fixed,
                        start,
                        CandidateScan {
                            repaired: true,
                            synthetic_close: true,
                            synthetic_suffix: scan.synthetic_suffix + 2,
                            ..scan
                        },
                        occurrences,
                    );
                }
                _ => return,
            }
        }
    };
    scan_attribute_list(candidate, start, scan, occurrences);
}

/// True when `text` starts with an attribute assignment
/// (`name='v'`, whitespace around the `=` allowed): what may
/// directly abut a closing quote without a separator in the
/// recovery shapes this layer reads (`other='v'name='good'`).
fn starts_attribute_assignment(text: &str) -> bool {
    let name_len = text
        .find(|c: char| attr_name_delimiter(c))
        .unwrap_or(text.len());
    if name_len == 0 {
        return false;
    }
    // Unicode whitespace around the `=` is the same separator
    // as XML whitespace everywhere this layer reads an
    // assignment (`other\u{a0}=\u{a0}'v'`), matching
    // `spaced_value_end` and the name delimiter.
    let after = text[name_len..].trim_start_matches(|c: char| c.is_whitespace());
    let Some(after) = after.strip_prefix('=') else {
        return false;
    };
    after
        .trim_start_matches(|c: char| c.is_whitespace())
        .starts_with(['\'', '"'])
}

/// True when `text` is an `=assignment` tail: one or more `=`
/// directly before an attribute assignment (`=other='v'`,
/// `==other='v'`). Abutting a quoted token or its garbage, the
/// `=` run is garbage and the assignment is the following
/// attribute, never a malformed `=other` occurrence swallowing
/// it. A spaced `=other='v'` is that malformed occurrence, as
/// before; only the abutting form resyncs.
fn assignment_tail(text: &str) -> bool {
    let rest = text.trim_start_matches('=');
    rest.len() < text.len() && starts_attribute_assignment(rest)
}

/// Scan the token starting at `start`, returning its end and
/// whether it split before a following assignment. The token
/// runs to a separator — whitespace of any kind (the XML four
/// and the Unicode spaces a malformed document may carry are
/// the same separator everywhere this layer reads a token),
/// `>`, or `<`, plus `/` when `abutting` (garbage after a
/// closing quote: a slash ends it so a following
/// `/other='v'` or the self-closing slash is never
/// swallowed) — except that a quoted section
/// runs to its matching quote, whitespace inside included, so
/// a dangling `' junk '` or `=other='a b'` token is consumed
/// whole instead of leaving its tail behind. A section opens
/// at the token start or directly after `=` with no quote
/// earlier in the segment since the last section: a quote
/// inside a word (`don't`, `bad'a='junk`, garbage
/// `junk"b="junk`) opens nothing, and neither does the quote
/// after an `=` that follows it, so the pairing never shifts
/// into the following attribute. An `=assignment` tail in the
/// token (`"a="junk=other='v'`, `'junk'=other='v'`) or an
/// assignment abutting a closing quote (`'junk'other='v'`)
/// splits the token before the assignment, which is the
/// following attribute; the `=` run stays with the token.
fn token_scan(candidate: &str, start: usize, abutting: bool) -> (usize, bool) {
    let mut pos = start;
    let mut segment = start;
    let mut prev: Option<char> = None;
    while pos < candidate.len() {
        let c = candidate[pos..].chars().next().unwrap();
        let separator = c.is_whitespace() || matches!(c, '>' | '<') || (abutting && c == '/');
        if separator {
            break;
        }
        if c == '=' && pos > start && starts_attribute_assignment(&candidate[pos + 1..]) {
            return (pos + 1, true);
        }
        // An assignment abutting a closing quote splits the
        // token before it, but only when that quote closed a
        // section or paired with an earlier in-word quote
        // (`'junk'other='v'`, `bad'junk'other='v'`): after a
        // lone in-word quote (`junk"b="junk`) the assignment
        // shape is garbage, not the following attribute.
        if pos > start
            && prev.is_some_and(|p| {
                matches!(p, '\'' | '"') && candidate[segment..pos].matches(p).count() % 2 == 0
            })
            && starts_attribute_assignment(&candidate[pos..])
        {
            return (pos, true);
        }
        if matches!(c, '\'' | '"')
            && (pos == start
                || (prev == Some('=') && !candidate[segment..pos].contains(['\'', '"'])))
        {
            match candidate[pos + c.len_utf8()..].find(c) {
                Some(at) => {
                    pos += c.len_utf8() + at + c.len_utf8();
                    segment = pos;
                    prev = Some(c);
                    continue;
                }
                None => return (candidate.len(), false),
            }
        }
        pos += c.len_utf8();
        prev = Some(c);
    }
    (pos, false)
}

/// The end of the unquoted token starting at `start`.
fn unquoted_token_end(candidate: &str, start: usize) -> usize {
    token_scan(candidate, start, false).0
}

/// The end of a quoted token plus the garbage abutting its
/// closing quote (`"a="junk`).
fn abutting_token_end(candidate: &str, start: usize) -> usize {
    token_scan(candidate, start, true).0
}

/// The end of the assignment-shaped token at `start`: a
/// punctuation run and name (`=other`, `/other`, `other`),
/// whitespace around its `=` included, through its quoted
/// value or unquoted token. A bare token ends at its name.
fn assignment_token_end(candidate: &str, start: usize) -> usize {
    let skip_ws = |mut at: usize| {
        while at < candidate.len() {
            let c = candidate[at..].chars().next().unwrap();
            if !c.is_whitespace() {
                break;
            }
            at += c.len_utf8();
        }
        at
    };
    let mut name_end = start;
    while candidate[name_end..].starts_with(['/', '=']) {
        name_end += 1;
    }
    while name_end < candidate.len() {
        let c = candidate[name_end..].chars().next().unwrap();
        if attr_name_delimiter(c) {
            break;
        }
        name_end += c.len_utf8();
    }
    if name_end == start {
        return abutting_token_end(candidate, start);
    }
    let eq = skip_ws(name_end);
    if !candidate[eq..].starts_with('=') {
        return name_end;
    }
    let value_at = skip_ws(eq + 1);
    match candidate[value_at..].chars().next() {
        Some(q @ ('\'' | '"')) => candidate[value_at + 1..]
            .find(q)
            .map(|at| value_at + 1 + at + 1)
            .unwrap_or(candidate.len()),
        Some(_) => abutting_token_end(candidate, value_at),
        None => eq + 1,
    }
}

/// True when the token at `start..end` is hostile: the scan
/// split it before a following assignment, it carries a
/// quoted section whose content ends in `=` (`"a="junk`,
/// `="a="junk`), or it carries a quote after `=` that opened
/// no section because a quote came earlier in the segment
/// (`bad'a='junk`, garbage `junk"b="junk`). Each shape shifts
/// the library iterator's quote pairing and loses the
/// following attribute when the token dangles off an
/// occurrence instead of standing as a stray token the scan
/// segments at, so the scan segments at the occurrence
/// carrying it. A quote inside a word with no `=` after it
/// (`don't`) and a clean assignment section (`=other='a b'`)
/// are not hostile.
fn hostile_token(candidate: &str, start: usize, end: usize, split: bool) -> bool {
    if split {
        return true;
    }
    let mut pos = start;
    let mut segment = start;
    let mut prev: Option<char> = None;
    while pos < end {
        let c = candidate[pos..].chars().next().unwrap();
        if matches!(c, '\'' | '"') {
            if pos == start || (prev == Some('=') && !candidate[segment..pos].contains(['\'', '"']))
            {
                let Some(at) = candidate[pos + c.len_utf8()..end].find(c) else {
                    return false;
                };
                if candidate[pos + c.len_utf8()..pos + c.len_utf8() + at].ends_with('=') {
                    return true;
                }
                pos += c.len_utf8() + at + c.len_utf8();
                segment = pos;
                prev = Some(c);
                continue;
            }
            if prev == Some('=') {
                return true;
            }
        }
        pos += c.len_utf8();
        prev = Some(c);
    }
    false
}

/// True when an assignment value carries a construct start: a
/// `<` opening an element, end tag, processing instruction, or
/// declaration (`<y b=`, `</b>`, `<b/>`, `<b c`, `<?`, `<!`).
/// A crossing value carrying one may be closed only by that
/// construct's quote, so the scan ends there and the
/// construct's attributes never leak as this tag's; a `<`
/// starting no construct (`a<b`, `a<`, `a < b`, `a<b=`) is
/// this tag's own value text and resyncs after its garbage
/// like the `>` and ends-in-`=` forms.
fn value_has_construct(value: &str) -> bool {
    for (at, c) in value.char_indices() {
        if c != '<' {
            continue;
        }
        let rest = &value[at + 1..];
        if rest.starts_with(['?', '!']) {
            return true;
        }
        if let Some(after) = rest.strip_prefix('/') {
            if after
                .chars()
                .next()
                .is_some_and(|c| c.is_alphabetic() || matches!(c, '_' | ':'))
            {
                return true;
            }
            continue;
        }
        let name_len = rest
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
            .unwrap_or(rest.len());
        if name_len > 0
            && rest
                .chars()
                .next()
                .is_some_and(|c| c.is_alphabetic() || matches!(c, '_' | ':'))
            && rest[name_len..]
                .chars()
                .next()
                .is_some_and(|c| c.is_whitespace() || matches!(c, '/' | '>'))
        {
            return true;
        }
    }
    false
}

/// One segmentation point in candidate coordinates: where the
/// prefix scan stops, the explicit occurrences the segment
/// itself records (name, span, has_eq), and where the suffix
/// rescan resumes. `preceding_extends` and `suffix_extends_to`
/// carry the neighbor-span rule: removing either neighbor of a
/// stray run takes the run along, while a hostile occurrence is
/// removed only by its own name, except that a stray chain
/// after it goes with either neighbor of the chain.
struct Segment {
    start: usize,
    explicit: Vec<(String, (usize, usize), bool)>,
    end: usize,
    preceding_extends: bool,
    suffix_extends_to: Option<usize>,
}

/// How the walk consumed one non-stray occurrence: it ends at
/// the offset, the walk bails to the iterator recovery, or the
/// occurrence carries a quoted token the iterator would misread
/// and the scan segments at it instead.
enum Consume {
    End(usize),
    Bail,
    Hostile {
        name: (usize, usize),
        has_eq: bool,
        end: usize,
    },
}

/// The first segmentation point in a candidate tag. A stray
/// token is slash/`=` punctuation alone or a quoted token of
/// any content (`'junk'`, `' junk '`, `'name=v'`), and a run is
/// consecutive stray tokens in any order or mixture,
/// whitespace-separated or abutting (`/ = 'junk'`, `'junk' =`,
/// `= =`); a quoted stray whose content ends in `=` takes the
/// garbage abutting its closing quote whole (`"a="junk`), the
/// form whose quote pairing the iterator shifts. The walk
/// consumes what is not stray — assignments (quoted values
/// whole, so stray-like text inside a value is a value), bare
/// names, and the tokens dangling off a bare or malformed
/// occurrence, which belong to that occurrence and are not
/// listed separately — and stops at the first run. It also
/// stops at a hostile occurrence: one carrying a quoted token
/// whose content ends in `=`, garbage carrying a `="` sequence
/// or an `=assignment` tail, or an in-word quote before `=`,
/// dangling off a bare or malformed occurrence or as an
/// assignment value with garbage abutting its closing quote,
/// which the iterator misreads the same way and loses the
/// following attribute. It bails (None) on a shape the
/// iterator recovery already judges: an unclosed quote, or a
/// crossing value carrying a construct start, whose closing
/// quote may belong to a following construct the scan must
/// not leak.
/// `synthetic_close` says the candidate's final `>` was
/// appended by the caller, so a slash before it is not a
/// self-closing slash in a whole-tag text (`offset` 0, the
/// root-open form whose self-closing slash was already
/// stripped); in bare attribute text a trailing slash stays
/// unlisted, as before.
fn segment_run(candidate: &str, offset: usize, synthetic_close: bool) -> Option<Segment> {
    if !candidate.starts_with('<') || candidate[1..].starts_with(['/', '?', '!']) {
        return None;
    }
    let name_end = candidate[1..]
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '>' | '=' | '\'' | '"'))
        .map(|at| at + 1)
        .unwrap_or(candidate.len());
    if name_end <= 1 {
        return None;
    }
    let skip_ws = |mut pos: usize| {
        while pos < candidate.len() {
            let c = candidate[pos..].chars().next().unwrap();
            if !c.is_whitespace() {
                break;
            }
            pos += c.len_utf8();
        }
        pos
    };
    // The stray token at `pos`, or None for anything else (an
    // assignment, a bare name, a slash-prefixed token, the
    // self-closing slash, an unclosed quote).
    let stray_token_at = |pos: usize| -> Option<(usize, usize)> {
        let c = candidate[pos..].chars().next()?;
        if matches!(c, '\'' | '"') {
            let close = candidate[pos + 1..].find(c).map(|at| pos + 1 + at)?;
            let end = close + 1;
            let after = &candidate[end..];
            // Garbage abutting a quoted token whose content ends
            // in `=` is part of the token: segmenting at the
            // closing quote alone would leave the garbage to
            // shift the suffix scan's pairing the same way. An
            // abutting assignment is the following attribute,
            // never garbage.
            let garbage = (candidate[pos + 1..close].ends_with('=')
                && after.chars().next().is_some_and(|a| {
                    !a.is_whitespace() && !matches!(a, '>' | '/' | '\'' | '"' | '<')
                })
                && !starts_attribute_assignment(after))
                || assignment_tail(after);
            return Some((
                pos,
                if garbage {
                    abutting_token_end(candidate, pos)
                } else {
                    end
                },
            ));
        }
        if !matches!(c, '/' | '=') {
            return None;
        }
        let mut run_end = pos;
        while candidate[run_end..].starts_with(['/', '=']) {
            run_end += 1;
        }
        // Punctuation abutting a name (`/name`, `=other`) is that
        // malformed occurrence, listed under its whole token,
        // not a stray run.
        if candidate[run_end..]
            .chars()
            .next()
            .is_some_and(|a| !attr_name_delimiter(a))
        {
            return None;
        }
        if candidate[pos..].starts_with("/>") {
            // The self-closing slash, unless the bracket is
            // synthetic and the slash is a whole-tag text's own
            // trailing slash.
            if synthetic_close && offset == 0 && pos + 2 == candidate.len() {
                return Some((pos, pos + 1));
            }
            return None;
        }
        // A punctuation run directly before the tag close whose
        // last slash is the self-closing slash (`=/>`, `//>`):
        // the stray token is the run without that slash. With a
        // synthetic close there is no self-closing slash, so the
        // whole run is stray.
        if candidate[run_end..].starts_with('>')
            && !(synthetic_close && run_end + 1 == candidate.len())
            && candidate[..run_end].ends_with('/')
            && run_end - pos > 1
        {
            return Some((pos, run_end - 1));
        }
        Some((pos, run_end))
    };
    // Consume one non-stray occurrence at `pos`.
    let consume_occurrence = |pos: usize| -> Consume {
        let mut name_end = pos;
        if candidate[name_end..].starts_with(['/', '=']) {
            while candidate[name_end..].starts_with(['/', '=']) {
                name_end += 1;
            }
        }
        let name_start = name_end;
        while name_end < candidate.len() {
            let c = candidate[name_end..].chars().next().unwrap();
            if attr_name_delimiter(c) {
                break;
            }
            name_end += c.len_utf8();
        }
        if name_end == name_start {
            return Consume::Bail;
        }
        let after_name = name_end;
        let eq = skip_ws(after_name);
        if !candidate[eq..].starts_with('=') {
            // A bare name: a quoted token after whitespace
            // dangles off it, consumed whole, not listed. One
            // whose content ends in `=` is hostile: the iterator
            // shifts its pairing and loses what follows, spaced
            // or abutting, so the scan segments at the bare
            // occurrence and rescans after the token, taking
            // abutting garbage whole and leaving an abutting
            // assignment to the suffix.
            let look = skip_ws(after_name);
            if look > after_name && candidate[look..].starts_with(['\'', '"']) {
                let q = candidate[look..].chars().next().unwrap();
                let Some(close) = candidate[look + 1..].find(q).map(|at| look + 1 + at) else {
                    return Consume::Bail;
                };
                let (end, split) = token_scan(candidate, look, true);
                if candidate[look + 1..close].ends_with('=')
                    || hostile_token(candidate, look, end, split)
                {
                    return Consume::Hostile {
                        name: (pos, after_name),
                        has_eq: name_start > pos,
                        end,
                    };
                }
                return Consume::End(unquoted_token_end(candidate, look));
            }
            return Consume::End(after_name);
        }
        let value_at = skip_ws(eq + 1);
        if candidate[value_at..].starts_with(['\'', '"']) {
            let q = candidate[value_at..].chars().next().unwrap();
            let Some(close) = candidate[value_at + 1..]
                .find(q)
                .map(|at| value_at + 1 + at)
            else {
                return Consume::Bail;
            };
            let value = &candidate[value_at + 1..close];
            let after = &candidate[close + 1..];
            // Garbage abutting the closing quote of a value
            // carrying markup or ending in `=` is the crossing
            // shape: the occurrence is malformed. A value
            // carrying a construct start may be closed only by
            // that construct's quote, so the iterator recovery
            // ends the scan there and the walk bails; without
            // one the garbage and the following attribute are
            // this tag's own, so the scan segments at the
            // occurrence and rescans after the garbage instead
            // of losing the following attribute to the shifted
            // pairing.
            let crossing = (value.contains('<') || value.contains('>') || value.ends_with('='))
                && after.chars().next().is_some_and(|a| {
                    !a.is_whitespace()
                        && !matches!(a, '>' | '/' | '<' | '\'' | '"')
                        && !starts_attribute_assignment(after)
                });
            if crossing {
                if value_has_construct(value) {
                    return Consume::Bail;
                }
                return Consume::Hostile {
                    name: (pos, after_name),
                    has_eq: true,
                    end: abutting_token_end(candidate, value_at),
                };
            }
            return Consume::End(close + 1);
        }
        // A missing value whose value position is the next
        // attribute (`name= other='v'`): that attribute is
        // preserved, not consumed as the value.
        if (eq > after_name || value_at > eq + 1)
            && starts_attribute_assignment(&candidate[value_at..])
        {
            return Consume::End(value_at);
        }
        if value_at >= candidate.len() || candidate[value_at..].starts_with(['>', '<']) {
            return Consume::End(value_at);
        }
        // An unquoted value and the tokens dangling off it
        // (`name=bad =other`, `name=bad 'good'`, `name= = bad`):
        // they belong to the malformed occurrence, as the
        // iterator recovery's run already treats them. A
        // dangling quoted token whose content ends in `=` makes
        // the occurrence hostile, as with a bare name.
        let (mut end, split) = token_scan(candidate, value_at, false);
        let mut hostile = hostile_token(candidate, value_at, end, split);
        if hostile {
            end = abutting_token_end(candidate, value_at);
        }
        let mut dangling_eq = candidate[value_at..end].starts_with('=')
            && !candidate[value_at..end].contains(['\'', '"']);
        loop {
            let mut look = end;
            while look < candidate.len() {
                let c = candidate[look..].chars().next().unwrap();
                if !c.is_whitespace() {
                    break;
                }
                look += c.len_utf8();
            }
            if look == end || look >= candidate.len() {
                break;
            }
            let c = candidate[look..].chars().next().unwrap();
            if matches!(c, '>' | '<')
                || !(matches!(c, '=' | '\'' | '"')
                    || (dangling_eq && !starts_attribute_assignment(&candidate[look..])))
            {
                break;
            }
            let (mut token_end, split) = token_scan(candidate, look, false);
            if hostile_token(candidate, look, token_end, split) {
                hostile = true;
                token_end = abutting_token_end(candidate, look);
            }
            dangling_eq = candidate[look..token_end].starts_with('=')
                && !candidate[look..token_end].contains(['\'', '"']);
            end = token_end;
        }
        if hostile {
            Consume::Hostile {
                name: (pos, after_name),
                has_eq: true,
                end,
            }
        } else {
            Consume::End(end)
        }
    };
    let mut pos = name_end;
    // Whether the occurrence just consumed was punctuation-
    // prefixed (`=other='v'`): an `=assignment` tail abutting
    // it is the next malformed token whole, never the stray
    // `=` plus a readable assignment — removing the nameless
    // neighbor must not promote it, as the spaced form lists.
    let mut prev_punct = false;
    loop {
        let before_ws = pos;
        pos = skip_ws(pos);
        if pos >= candidate.len() || candidate[pos..].starts_with('>') {
            return None;
        }
        // An `=assignment` abutting the previous occurrence
        // (`name='good'=other='v'`) is the stray `=` run plus
        // the following attribute: segment at the run so the
        // assignment stays readable instead of reading as a
        // malformed `=other` occurrence. A spaced `=other='v'`
        // keeps that malformed reading, as before.
        if pos == before_ws && pos > name_end && assignment_tail(&candidate[pos..]) {
            if prev_punct {
                let end = assignment_token_end(candidate, pos);
                let mut name_end = pos;
                while candidate[name_end..].starts_with(['/', '=']) {
                    name_end += 1;
                }
                while name_end < candidate.len() {
                    let c = candidate[name_end..].chars().next().unwrap();
                    if attr_name_delimiter(c) {
                        break;
                    }
                    name_end += c.len_utf8();
                }
                return Some(Segment {
                    start: pos,
                    explicit: vec![(candidate[pos..name_end].to_string(), (pos, end), true)],
                    end,
                    preceding_extends: false,
                    suffix_extends_to: None,
                });
            }
            let mut end = pos;
            while candidate[end..].starts_with('=') {
                end += 1;
            }
            return Some(Segment {
                start: pos,
                explicit: vec![(candidate[pos..end].to_string(), (pos, end), true)],
                end,
                preceding_extends: true,
                suffix_extends_to: Some(pos),
            });
        }
        if let Some(first) = stray_token_at(pos) {
            let mut tokens = vec![first];
            let mut end = first.1;
            loop {
                let look = skip_ws(end);
                if look >= candidate.len() || candidate[look..].starts_with('>') {
                    break;
                }
                match stray_token_at(look) {
                    Some(token) => {
                        end = token.1;
                        tokens.push(token);
                    }
                    None => break,
                }
            }
            return Some(Segment {
                start: pos,
                explicit: tokens
                    .into_iter()
                    .map(|span| (candidate[span.0..span.1].to_string(), span, true))
                    .collect(),
                end,
                preceding_extends: true,
                suffix_extends_to: Some(pos),
            });
        }
        // The self-closing slash ends the attribute list.
        if candidate[pos..].starts_with("/>") {
            return None;
        }
        // A punctuation-name token after a non-XML-whitespace
        // separator (`name='good'\u{a0}=junk='x'`, a bare-text
        // or rescan tail starting `\u{a0}=junk='x'`): the
        // iterator reads the separator as a name and the `=`
        // as its assignment, listing phantom fragments or
        // nothing. Segment at the token and list it whole,
        // as the spaced form lists through the iterator.
        if candidate[before_ws..pos]
            .chars()
            .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\t' | '\r' | '\n'))
            && candidate[pos..].starts_with(['/', '='])
            && stray_token_at(pos).is_none()
            && let Consume::End(end) = consume_occurrence(pos)
        {
            let mut name_end = pos;
            while candidate[name_end..].starts_with(['/', '=']) {
                name_end += 1;
            }
            while name_end < candidate.len() {
                let c = candidate[name_end..].chars().next().unwrap();
                if attr_name_delimiter(c) {
                    break;
                }
                name_end += c.len_utf8();
            }
            return Some(Segment {
                start: pos,
                explicit: vec![(candidate[pos..name_end].to_string(), (pos, end), true)],
                end,
                preceding_extends: false,
                suffix_extends_to: None,
            });
        }
        match consume_occurrence(pos) {
            Consume::End(next) => {
                prev_punct = candidate[pos..].starts_with(['/', '=']);
                pos = next;
            }
            Consume::Bail => return None,
            Consume::Hostile { name, has_eq, end } => {
                // A hostile nameless occurrence whose token
                // split before an `=assignment` tail
                // (`=other=bad=more='v'`): the tail lists
                // whole malformed in the suffix, as after a
                // complete nameless occurrence, instead of
                // the split keeping its `=` and promoting it.
                let end = if candidate[name.0..].starts_with(['/', '='])
                    && end > pos
                    && candidate[..end].ends_with('=')
                    && assignment_tail(&candidate[end - 1..])
                {
                    end - 1
                } else {
                    end
                };
                // A stray chain after the hostile occurrence
                // lists as its own tokens, and either neighbor
                // of the chain takes it along: the occurrence's
                // span extends over it, and the suffix's first
                // occurrence extends back over it.
                let mut explicit =
                    vec![(candidate[name.0..name.1].to_string(), (pos, end), has_eq)];
                let mut resume = end;
                let mut suffix_extends_to = None;
                loop {
                    let look = skip_ws(resume);
                    if look >= candidate.len() || candidate[look..].starts_with('>') {
                        break;
                    }
                    let Some(token) = stray_token_at(look) else {
                        break;
                    };
                    if suffix_extends_to.is_none() {
                        suffix_extends_to = Some(token.0);
                    }
                    explicit[0].1.1 = token.1;
                    explicit.push((candidate[token.0..token.1].to_string(), token, true));
                    resume = token.1;
                }
                return Some(Segment {
                    start: pos,
                    explicit,
                    end: resume,
                    preceding_extends: false,
                    suffix_extends_to,
                });
            }
        }
    }
}

/// True when any consumed span satisfies `check`, pruning spans
/// that end at or before `pos` from future checks. Pruning is
/// sound only while positions advance, so a position behind the
/// last pruned one checks the whole list instead.
fn consumed_any(
    consumed: &[(usize, usize)],
    head: &mut usize,
    pruned_at: &mut usize,
    pos: usize,
    mut check: impl FnMut(usize, usize) -> bool,
) -> bool {
    if pos < *pruned_at {
        return consumed.iter().any(|&(from, to)| check(from, to));
    }
    while *head < consumed.len() && consumed[*head].1 <= pos {
        *head += 1;
    }
    *pruned_at = pos;
    consumed[*head..].iter().any(|&(from, to)| check(from, to))
}

/// Walk the library's attribute iterator over one candidate tag,
/// recording well-formed and malformed occurrences alike.
fn scan_attribute_list(
    candidate: &str,
    start: BytesStart<'_>,
    scan: CandidateScan,
    occurrences: &mut Vec<AttrOccurrence>,
) {
    let CandidateScan {
        offset,
        tag_len,
        depth,
        repaired,
        synthetic_close,
        synthetic_suffix,
    } = scan;
    // Map a candidate offset back to the caller's text, clamped to
    // it: synthetic prefix/suffix bytes map to the nearest edge.
    let map = |at: usize| at.saturating_sub(offset).min(tag_len);
    // Segment at the first stray-token run or hostile
    // occurrence, when there is one: scan the attributes before
    // it, record the segment's own occurrences, then rescan the
    // rest as bare attribute text. The library iterator alone
    // misreads these shapes — a quoted stray shifts its quote
    // pairing (`'name=v'` reads as the modeled attribute,
    // `' junk '` vanishes, `'junk' =` and `"a="junk` consume the
    // following attribute), punctuation runs are read as a key
    // (`/ = 'junk'`) or consume what follows (`= = other='v'`),
    // and a quoted token ending in `=` dangling off an
    // occurrence or carrying garbage after its value loses the
    // following attribute the same way — so the following
    // attribute would be lost or a removal would corrupt the
    // tag. Neighbor spans extend over a stray run: removing
    // either neighbor takes every stray token along, and setting
    // a malformed neighbor removes it with the run instead of
    // appending beside a duplicate. `depth` bounds the
    // segmentation; each segment starts strictly later in the
    // tag.
    if depth < 256
        && let Some(segment) = segment_run(candidate, offset, synthetic_close)
    {
        let list_start = occurrences.len();
        // Trim the separator before the segment from the
        // prefix candidate: a non-XML-whitespace separator
        // left trailing (`name='good'\u{a0}' junk '`) is read
        // by the iterator as part of a phantom occurrence.
        let prefix = format!(
            "{}>",
            candidate[..segment.start].trim_end_matches(|c: char| c.is_whitespace())
        );
        scan_candidate_attributes(
            &prefix,
            CandidateScan {
                offset,
                tag_len: map(segment.start),
                depth: depth + 1,
                repaired: false,
                synthetic_close: true,
                synthetic_suffix: 1,
            },
            occurrences,
        );
        if segment.preceding_extends && occurrences.len() > list_start {
            // Over the run and the separator after it, so a
            // non-XML-whitespace separator (`' junk '\u{a0}
            // other='v'`) does not survive joining what
            // remains; the removal leaves a separator space
            // when one is needed.
            let mut extended = segment.end;
            while extended < candidate.len() {
                let c = candidate[extended..].chars().next().unwrap();
                if !c.is_whitespace() {
                    break;
                }
                extended += c.len_utf8();
            }
            let preceding = occurrences.len() - 1;
            occurrences[preceding].span.1 = occurrences[preceding].span.1.max(map(extended));
        }
        for (name, span, has_eq) in segment.explicit {
            occurrences.push(AttrOccurrence {
                name,
                value: None,
                span: (
                    map(occurrence_start(candidate, span.0, offset)),
                    map(span.1),
                ),
                has_eq,
                unrecovered: false,
                terminal: false,
            });
        }
        let rest = &candidate[segment.end..];
        let suffix = format!("<x {rest}");
        let mut recovered = Vec::new();
        scan_candidate_attributes(
            &suffix,
            CandidateScan {
                offset: 3,
                // The rest ends with the candidate's close:
                // a real `>` or the appended `>`/`/>`. None of
                // it is attribute text in the suffix scan.
                tag_len: rest.len().saturating_sub(synthetic_suffix.max(1)),
                depth: depth + 1,
                repaired,
                synthetic_close,
                synthetic_suffix,
            },
            &mut recovered,
        );
        for (index, mut occurrence) in recovered.into_iter().enumerate() {
            occurrence.span.0 = if occurrence.span.0 == 0 {
                map(occurrence_start(candidate, segment.end, offset))
            } else {
                occurrence.span.0 + map(segment.end)
            };
            if index == 0
                && let Some(at) = segment.suffix_extends_to
            {
                occurrence.span.0 = occurrence
                    .span
                    .0
                    .min(map(occurrence_start(candidate, at, offset)));
            }
            occurrence.span.1 += map(segment.end);
            if let Some(value) = &mut occurrence.value {
                value.0 += map(segment.end);
                value.1 += map(segment.end);
            }
            occurrences.push(occurrence);
        }
        return;
    }
    let items: Vec<_> = start.attributes().with_checks(false).collect();
    // A stray token between attributes (`name='good' /
    // other='v'`, a dangling `=`, a quoted `'junk'`) is listed
    // as its own malformed occurrence, and removing either
    // neighbor takes it along: the preceding occurrence's span
    // extends over it as the token is seen, and the following
    // occurrence's span extends back over it when it is pushed.
    // `stray_token` carries the mapped span start of the first
    // token in a consecutive run and the index of the occurrence
    // before the run, when there is one in this candidate.
    let list_start = occurrences.len();
    let mut stray_token: Option<(usize, Option<usize>)> = None;
    // A slash abutting the element name (`<package/ name='good'>`)
    // never reaches the iterator: list it the same way, with the
    // following occurrence's span extending back over it. The
    // self-closing slash (`<package/>`, `<package />`) is not
    // followed by whitespace inside the tag and is not listed.
    if candidate.starts_with('<') && !candidate[1..].starts_with(['/', '?', '!']) {
        let name_end = candidate[1..]
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '>' | '=' | '\'' | '"'))
            .map(|at| at + 1)
            .unwrap_or(candidate.len());
        let mut token_end = name_end;
        while candidate[token_end..].starts_with('/') {
            token_end += 1;
        }
        if token_end > name_end
            && candidate[token_end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_whitespace())
        {
            let span = (map(name_end), map(token_end));
            stray_token = Some((span.0, None));
            occurrences.push(AttrOccurrence {
                name: candidate[name_end..token_end].to_string(),
                value: None,
                span,
                has_eq: true,
                unrecovered: false,
                terminal: false,
            });
        }
    }
    // Candidate-coordinate spans a malformed occurrence's unquoted
    // run already consumed: iterator items inside one are recovery
    // noise from the consumed text, not attributes of their own
    // (the `=other` in `name=bad =other='v'` is not listed, and
    // removing `other` does not reach inside the run).
    let mut consumed: Vec<(usize, usize)> = Vec::new();
    // Spans ending at or before the current item's position can
    // never contain a later item, so the consumed check prunes
    // them instead of rescanning every span per item — quadratic
    // in a tag full of malformed occurrences. Item positions
    // advance through the tag; a position that ever went
    // backwards falls back to the whole list.
    let mut consumed_head = 0usize;
    let mut consumed_pruned_at = 0usize;
    for item in items {
        match item {
            Ok(attribute) => {
                let key = attribute.key.as_ref();
                let Cow::Borrowed(value) = attribute.value else {
                    continue;
                };
                let value_start = value.as_ptr() as usize - candidate.as_ptr() as usize;
                let value_end = value_start + value.len();
                // A value running into the repair quote (or past
                // the caller's text) is the unclosed occurrence:
                // malformed, with its span clamped to the tag. The
                // retry candidate carries the repair quote inside
                // its text, so the value ends one byte short of the
                // end there.
                let unclosed = repaired && value_end + 1 >= offset + tag_len;
                // A value closed only by a following construct's
                // quote reads markup as the value
                // (`c='unclosed> <y b='2'/>`): what abuts the
                // closing quote is garbage that is not an attribute
                // assignment. The judgement is on the value and
                // the abutting text alone, never on a later
                // iterator error: a legit quoted `<`/`>` followed
                // by a separator or an assignment (`c='a>b' d='2'`,
                // `name='a<b' other=bad`) reads whole however the
                // later attributes scan, as does a quote-adjacent
                // assignment.
                let after_quote = &candidate[(value_end + 1).min(candidate.len())..];
                let bad_garbage = after_quote.chars().next().is_some_and(|c| {
                    !c.is_whitespace()
                        && !matches!(c, '/' | '>')
                        && !starts_attribute_assignment(after_quote)
                });
                let crossing = bad_garbage
                    && (value.contains('<') || value.contains('>') || value.ends_with('='));
                let malformed = unclosed || crossing;
                // Scan back from the opening quote over `=`
                // and whitespace of any kind to the name: the
                // name and span derive from the same trimmed
                // computation, so a key carrying a Unicode
                // separator (`junk\u{a0}more='x'`,
                // `other2\u{a0}='w'`) lists the assignment
                // after it under its own name with its whole
                // span, as the ASCII-space form does.
                let name_end = {
                    let mut at = value_start.saturating_sub(1);
                    while at > 0 && candidate[..at].ends_with(|c: char| c.is_whitespace()) {
                        at -= candidate[..at].chars().last().unwrap().len_utf8();
                    }
                    if at > 0 && candidate.as_bytes()[at - 1] == b'=' {
                        at -= 1;
                    }
                    while at > 0 && candidate[..at].ends_with(|c: char| c.is_whitespace()) {
                        at -= candidate[..at].chars().last().unwrap().len_utf8();
                    }
                    at
                };
                let name_start = attr_name_start(candidate, name_end);
                let name = if name_start < name_end {
                    candidate[name_start..name_end].to_string()
                } else {
                    key.trim_matches(|c: char| c.is_whitespace()).to_string()
                };
                if consumed_any(
                    &consumed,
                    &mut consumed_head,
                    &mut consumed_pruned_at,
                    name_start,
                    |from, to| from < name_start && name_start < to,
                ) {
                    continue;
                }
                // Bare tokens before the name inside the
                // library's key (`junk\u{a0}more='x'` keys
                // whole) are occurrences of their own, as the
                // ASCII-space form lists them; a punctuation
                // or quoted token among them lists for the
                // gate like its spaced form.
                let key_start = key.as_ptr() as usize - candidate.as_ptr() as usize;
                if key_start < name_start {
                    let mut token_start: Option<usize> = None;
                    for (rel, c) in candidate[key_start..name_start].char_indices() {
                        let at = key_start + rel;
                        if c.is_whitespace() {
                            if let Some(start) = token_start.take() {
                                let mut span =
                                    (map(occurrence_start(candidate, start, offset)), map(at));
                                if let Some((stray_start, _)) = stray_token.take() {
                                    span.0 = span.0.min(stray_start);
                                }
                                occurrences.push(AttrOccurrence {
                                    name: candidate[start..at].to_string(),
                                    value: None,
                                    span,
                                    has_eq: candidate[start..].starts_with(['/', '=', '\'', '"']),
                                    unrecovered: false,
                                    terminal: false,
                                });
                            }
                        } else if token_start.is_none() {
                            token_start = Some(at);
                        }
                    }
                }
                let mut occurrence = AttrOccurrence {
                    name,
                    value: if malformed {
                        None
                    } else {
                        Some((map(value_start), map(value_end)))
                    },
                    span: (
                        map(occurrence_start(candidate, name_start, offset)),
                        map(value_end + 1),
                    ),
                    has_eq: true,
                    unrecovered: false,
                    terminal: malformed,
                };
                if let Some((stray_start, _)) = stray_token.take() {
                    occurrence.span.0 = occurrence.span.0.min(stray_start);
                }
                occurrences.push(occurrence);
                if malformed {
                    // An unclosed or crossing quote ends this
                    // tag's attribute list: the iterator items
                    // after it belong to the following construct
                    // the quote pairing swallowed, and listing or
                    // reading them would leak that construct's
                    // attributes as this tag's.
                    break;
                }
            }
            Err(error) => {
                use quick_xml::events::attributes::AttrError;
                // Error positions are relative to the tag content,
                // which starts just past the `<`.
                if let AttrError::ExpectedName(pos) = error {
                    // A value with no name before its `=`. The
                    // iterator recovery swallows the orphan value
                    // whole, so listing only the `=` would drop
                    // the rest of the token and removing a
                    // neighbor would promote what remains
                    // (`name='good' =other='v'` removing `name`
                    // must not leave a readable `other`). List
                    // the whole token as one malformed
                    // occurrence: punctuation plus the name
                    // abutting it when there is one (`=other`,
                    // `==other`), the punctuation alone over an
                    // orphan quoted or spaced value, span
                    // covering the value, quoted whitespace
                    // included, so later iterator items inside
                    // it are recovery noise. A token a malformed
                    // occurrence already consumed
                    // (`name=bad =other='v'`) is not listed again.
                    let eq = (pos + 1).min(candidate.len());
                    let mut token_start = eq;
                    while token_start > 0
                        && matches!(candidate.as_bytes()[token_start - 1], b'/' | b'=')
                    {
                        token_start -= 1;
                    }
                    let mut punct_end = token_start;
                    while punct_end < candidate.len()
                        && matches!(candidate.as_bytes()[punct_end], b'/' | b'=')
                    {
                        punct_end += 1;
                    }
                    if consumed_any(
                        &consumed,
                        &mut consumed_head,
                        &mut consumed_pruned_at,
                        token_start,
                        |from, to| from <= token_start && token_start < to,
                    ) {
                        continue;
                    }
                    // The end of a spaced assignment value
                    // (`=other = 'v'`, `=other= 'v'`): whitespace
                    // around the `=` is an assignment everywhere
                    // else, so the occurrence spans it whole. A
                    // value position starting another assignment
                    // is that attribute, left to the tail rescan.
                    let spaced_value_end = |name_end: usize| -> Option<usize> {
                        let skip_ws = |mut at: usize| {
                            while at < candidate.len() {
                                let c = candidate[at..].chars().next().unwrap();
                                if !c.is_whitespace() {
                                    break;
                                }
                                at += c.len_utf8();
                            }
                            at
                        };
                        let eq_at = skip_ws(name_end);
                        if !candidate[eq_at..].starts_with('=') {
                            return None;
                        }
                        let value_at = skip_ws(eq_at + 1);
                        if starts_attribute_assignment(&candidate[value_at..]) {
                            return Some(value_at);
                        }
                        Some(match candidate[value_at..].chars().next() {
                            Some(q @ ('\'' | '"')) => candidate[value_at + 1..]
                                .find(q)
                                .map(|at| value_at + 1 + at + 1)
                                .unwrap_or(candidate.len()),
                            Some(_) => abutting_token_end(candidate, value_at),
                            None => eq_at + 1,
                        })
                    };
                    let after = candidate[punct_end..].chars().next();
                    let (name_end, mut token_end) = match after {
                        Some(c) if !attr_name_delimiter(c) => {
                            let mut name_end = punct_end;
                            while name_end < candidate.len() {
                                let c = candidate[name_end..].chars().next().unwrap();
                                if attr_name_delimiter(c) {
                                    break;
                                }
                                name_end += c.len_utf8();
                            }
                            // The occurrence ends at its own
                            // parsed value end; any abutting
                            // remainder is the tail rescan's.
                            let token_end = spaced_value_end(name_end).unwrap_or(name_end);
                            (name_end, token_end)
                        }
                        Some(q @ ('\'' | '"')) => (
                            punct_end,
                            candidate[punct_end + 1..]
                                .find(q)
                                .map(|at| punct_end + 1 + at + 1)
                                .unwrap_or(candidate.len()),
                        ),
                        _ => {
                            // A spaced orphan value the recovery
                            // swallows (`= other='v'`, `= =other`,
                            // `= other=bad`, NBSP-separated alike;
                            // reached only when segmentation
                            // bails): span it too, or a neighbor
                            // removal would promote it the same
                            // way. A lone punctuation token spans
                            // only itself; what follows stays
                            // readable.
                            let mut look = punct_end;
                            while look < candidate.len() {
                                let c = candidate[look..].chars().next().unwrap();
                                if !c.is_whitespace() {
                                    break;
                                }
                                look += c.len_utf8();
                            }
                            let token_end = if look > punct_end
                                && candidate[look..]
                                    .chars()
                                    .next()
                                    .is_some_and(|c| !matches!(c, '>' | '<'))
                            {
                                let mut name_end = look;
                                while candidate[name_end..].starts_with(['/', '=']) {
                                    name_end += 1;
                                }
                                while name_end < candidate.len() {
                                    let c = candidate[name_end..].chars().next().unwrap();
                                    if attr_name_delimiter(c) {
                                        break;
                                    }
                                    name_end += c.len_utf8();
                                }
                                if name_end > look {
                                    spaced_value_end(name_end).unwrap_or(name_end)
                                } else {
                                    abutting_token_end(candidate, look)
                                }
                            } else {
                                punct_end
                            };
                            (punct_end, token_end)
                        }
                    };
                    // What the iterator recovery swallows after
                    // the `=`: a quoted value whole, anything
                    // else to the next XML whitespace. A split
                    // tail inside that span (`junk='x'` abutting
                    // the value) yields no iterator item, so it
                    // is rescanned and listed here; swallowed
                    // garbage with no assignment in it belongs
                    // to the token's span instead.
                    let recovery_end = {
                        let mut at = (eq + 1).min(candidate.len());
                        while at < candidate.len()
                            && matches!(candidate.as_bytes()[at], b' ' | b'\t' | b'\r' | b'\n')
                        {
                            at += 1;
                        }
                        match candidate[at..].chars().next() {
                            Some(q @ ('\'' | '"')) => candidate[at + 1..]
                                .find(q)
                                .map(|found| at + 1 + found + 1)
                                .unwrap_or(candidate.len()),
                            _ => candidate[at..]
                                .find([' ', '\t', '\r', '\n'])
                                .map(|found| at + found)
                                .unwrap_or(candidate.len()),
                        }
                    };
                    // An assignment starting exactly at the token
                    // end is the same split tail even when the
                    // recovery stopped earlier (a quoted value
                    // carrying whitespace, a spaced `=` whose
                    // value position is the next attribute):
                    // the iterator items for it are phantom
                    // fragments of the consumed text.
                    let abutting_remainder = candidate[token_end..]
                        .chars()
                        .next()
                        .is_some_and(|c| !c.is_whitespace() && !matches!(c, '>' | '<'));
                    // A remainder separated only by non-XML
                    // whitespace (`=other='v'\u{a0}junk=bad`) is
                    // inside the iterator's XML-whitespace
                    // recovery swallow — or past a recovery end
                    // a quoted value carrying whitespace cut
                    // short (`=other='a b'\u{a0}junk='x'`) — so
                    // it yields no clean iterator item either:
                    // rescan it like the abutting remainder,
                    // whatever the separator kind. An
                    // XML-whitespace-separated remainder is the
                    // iterator's own next item, never rescanned.
                    // The end of an assignment starting at `at`,
                    // whitespace around its `=` included
                    // (`other2 =\u{a0}'w'`): the abutting token
                    // scan stops at that whitespace and would
                    // rescan only the bare name.
                    let assignment_end = |at: usize| -> usize {
                        let mut name_end = at;
                        while name_end < candidate.len() {
                            let c = candidate[name_end..].chars().next().unwrap();
                            if attr_name_delimiter(c) {
                                break;
                            }
                            name_end += c.len_utf8();
                        }
                        spaced_value_end(name_end)
                            .unwrap_or_else(|| abutting_token_end(candidate, at))
                    };
                    let separated_remainder_end = {
                        let mut look = token_end;
                        while look < candidate.len() {
                            let c = candidate[look..].chars().next().unwrap();
                            if !c.is_whitespace() || matches!(c, ' ' | '\t' | '\r' | '\n') {
                                break;
                            }
                            look += c.len_utf8();
                        }
                        if look > token_end
                            && candidate[look..]
                                .chars()
                                .next()
                                .is_some_and(|c| !matches!(c, '>' | '<'))
                        {
                            if starts_attribute_assignment(&candidate[look..]) {
                                assignment_end(look)
                            } else {
                                abutting_token_end(candidate, look)
                            }
                        } else {
                            token_end
                        }
                    };
                    let tail_end = if starts_attribute_assignment(&candidate[token_end..]) {
                        recovery_end.max(assignment_end(token_end))
                    } else if abutting_remainder {
                        recovery_end.max(unquoted_token_end(candidate, token_end))
                    } else {
                        recovery_end
                    }
                    .max(separated_remainder_end);
                    let mut recovered = Vec::new();
                    if token_end < tail_end && depth >= 32 {
                        // Tail rescans recurse like the other
                        // rescans, bounded the same way: at the
                        // cap the token spans the whole tail,
                        // listed whole, instead of recursing
                        // (and copying) without bound. The span
                        // trims the tag close like the rescan
                        // tail, so removing the capped token
                        // never takes the self-closing slash.
                        token_end += candidate[token_end..tail_end]
                            .trim_end_matches(['>', '/'])
                            .len();
                    } else if token_end < tail_end {
                        let tail = &candidate[token_end..tail_end];
                        let tail = tail.trim_end_matches(['>', '/']);
                        if !tail.is_empty() {
                            let retry = format!("<x {tail}>");
                            scan_candidate_attributes(
                                &retry,
                                CandidateScan {
                                    offset: 3,
                                    tag_len: tail.len(),
                                    depth: depth + 1,
                                    repaired,
                                    synthetic_close: true,
                                    synthetic_suffix: 1,
                                },
                                &mut recovered,
                            );
                            for occurrence in &mut recovered {
                                occurrence.span.0 = if occurrence.span.0 == 0 {
                                    map(occurrence_start(candidate, token_end, offset))
                                } else {
                                    occurrence.span.0 + map(token_end)
                                };
                                occurrence.span.1 += map(token_end);
                                if let Some(value) = &mut occurrence.value {
                                    value.0 += map(token_end);
                                    value.1 += map(token_end);
                                }
                            }
                        }
                        // A tail that trims to nothing is only
                        // the tag close: the token span ends
                        // before it, the consumed span still
                        // covers the tail.
                    }
                    let consumed_end = token_end.max(tail_end);
                    if consumed_end > token_start {
                        consumed.push((token_start, consumed_end));
                    }
                    let mut occurrence = AttrOccurrence {
                        name: candidate[token_start..name_end].to_string(),
                        value: None,
                        span: (
                            map(occurrence_start(candidate, token_start, offset)),
                            map(token_end),
                        ),
                        has_eq: true,
                        unrecovered: false,
                        terminal: false,
                    };
                    if let Some((stray_start, _)) = stray_token.take() {
                        occurrence.span.0 = occurrence.span.0.min(stray_start);
                    }
                    occurrences.push(occurrence);
                    occurrences.extend(recovered);
                    continue;
                }
                let unquoted = matches!(error, AttrError::UnquotedValue(_));
                let (pos, has_eq) = match error {
                    AttrError::ExpectedName(_) => unreachable!(),
                    AttrError::ExpectedEq(pos) => (pos + 1, false),
                    AttrError::ExpectedValue(pos) => (pos + 1, true),
                    AttrError::UnquotedValue(pos) => (pos + 1, true),
                    AttrError::ExpectedQuote(pos, _) => (pos + 1, true),
                    AttrError::Duplicated(pos, _) => (pos + 1, true),
                };
                // The malformed name ends before the error
                // position: scan back over whitespace, the `=`
                // when there is one, and whitespace again.
                let mut name_end = pos.min(candidate.len());
                while name_end > 0 && candidate[..name_end].ends_with(|c: char| c.is_whitespace()) {
                    name_end -= candidate[..name_end].chars().last().unwrap().len_utf8();
                }
                if has_eq && name_end > 0 && candidate.as_bytes()[name_end - 1] == b'=' {
                    name_end -= 1;
                    while name_end > 0
                        && candidate[..name_end].ends_with(|c: char| c.is_whitespace())
                    {
                        name_end -= candidate[..name_end].chars().last().unwrap().len_utf8();
                    }
                }
                let name_start = attr_name_start(candidate, name_end);
                // A stray token with no name of its own: slashes
                // or `=` punctuation alone (`name='good' /
                // other='v'`, a leading `/ name='good'`, a
                // dangling `=`) or a quoted token (`'junk'`). The
                // name scan above reads at most one slash of it
                // as a bare name, which the name listing would
                // drop. List the whole token verbatim as a
                // malformed occurrence instead, so the gate sees
                // it and a removal never leaves it unlisted. A
                // token a malformed occurrence's run already
                // consumed (`name= / other='v'`, `name=bad
                // 'good'`) is not listed again. The self-closing
                // slash never reaches the iterator, so it is
                // never listed.
                let mut token_start = name_end;
                while token_start > 0
                    && matches!(candidate.as_bytes()[token_start - 1], b'/' | b'=')
                {
                    token_start -= 1;
                }
                let punctuation = token_start < name_end
                    && name_start >= token_start
                    && candidate[name_start..name_end]
                        .chars()
                        .all(|c| matches!(c, '/' | '='));
                // The error position can land inside the token
                // (`==`, `/=`): the token runs to the end of the
                // punctuation, not to the position.
                let mut token_end = name_end;
                if punctuation {
                    while token_end < candidate.len()
                        && matches!(candidate.as_bytes()[token_end], b'/' | b'=')
                    {
                        token_end += 1;
                    }
                } else {
                    // A quoted token: the matching opening quote
                    // is the previous quote of the same kind, the
                    // token between them carries no whitespace
                    // (`'junk'`, never `' junk'`), and it starts
                    // at a separator, not inside a word or a
                    // value the quote pairing already shifted.
                    token_start = candidate[..name_end]
                        .chars()
                        .last()
                        .filter(|c| matches!(c, '\'' | '"'))
                        .and_then(|q| candidate[..name_end - q.len_utf8()].rfind(q))
                        .filter(|&at| {
                            !candidate[at..name_end].chars().any(|c| c.is_whitespace())
                                && (at == 0
                                    || candidate[..at].chars().last().is_some_and(|c| {
                                        c.is_whitespace() || matches!(c, '=' | '/')
                                    }))
                        })
                        .unwrap_or(name_end);
                }
                if token_start < name_end && (punctuation || !has_eq) {
                    // A single slash abutting the tag close is
                    // the self-closing slash, however the
                    // preceding separator was written
                    // (`<x\u{a0}name='good'/>` reaches the
                    // iterator, the ASCII form does not).
                    if punctuation
                        && !synthetic_close
                        && candidate[token_start..token_end] == *"/"
                        && candidate[token_end..] == *">"
                    {
                        continue;
                    }
                    // A quoted token already inside a recorded
                    // occurrence is iterator recovery noise, not
                    // a stray: `name='good'\u{a0}/>` errors on
                    // the separator after the value and the
                    // token scan reads the value itself back.
                    if !punctuation
                        && occurrences[list_start..].iter().any(|occurrence| {
                            occurrence.span.0 <= map(token_start)
                                && map(token_end) <= occurrence.span.1
                        })
                    {
                        continue;
                    }
                    // A bare name separated from its dangling
                    // quoted token by Unicode whitespace
                    // (`name\u{a0}'good'`): the iterator errors
                    // past the token, so the name never lists
                    // and the token reads as a stray extending
                    // the following span. Record the bare
                    // occurrence whole, as the ASCII form does.
                    if !punctuation {
                        let mut prev_end = token_start;
                        while prev_end > 0
                            && candidate[..prev_end].ends_with(|c: char| c.is_whitespace())
                        {
                            prev_end -= candidate[..prev_end].chars().last().unwrap().len_utf8();
                        }
                        if prev_end < token_start && prev_end > 0 {
                            let seg_start = attr_name_start(candidate, prev_end);
                            let segment = &candidate[seg_start..prev_end];
                            let element_name = seg_start <= 1 && candidate.starts_with('<');
                            if !segment.is_empty()
                                && !element_name
                                && !segment.chars().all(|c| matches!(c, '/' | '='))
                                && !occurrences[list_start..].iter().any(|occurrence| {
                                    occurrence.span.0 <= map(seg_start)
                                        && map(prev_end) <= occurrence.span.1
                                })
                            {
                                let mut span = (
                                    map(occurrence_start(candidate, seg_start, offset)),
                                    map(token_end),
                                );
                                if let Some((stray_start, _)) = stray_token.take() {
                                    span.0 = span.0.min(stray_start);
                                }
                                occurrences.push(AttrOccurrence {
                                    name: segment.to_string(),
                                    value: None,
                                    span,
                                    has_eq: segment.starts_with(['/', '=']),
                                    unrecovered: false,
                                    terminal: false,
                                });
                                continue;
                            }
                        }
                    }
                    if consumed_any(
                        &consumed,
                        &mut consumed_head,
                        &mut consumed_pruned_at,
                        token_start,
                        |from, to| from <= token_start && token_end <= to,
                    ) {
                        continue;
                    }
                    let span = (
                        map(occurrence_start(candidate, token_start, offset)),
                        map(token_end),
                    );
                    match stray_token {
                        Some((_, preceding)) => {
                            if let Some(preceding) = preceding {
                                occurrences[preceding].span.1 =
                                    occurrences[preceding].span.1.max(span.1);
                            }
                        }
                        None => {
                            let preceding =
                                (occurrences.len() > list_start).then(|| occurrences.len() - 1);
                            if let Some(preceding) = preceding {
                                occurrences[preceding].span.1 =
                                    occurrences[preceding].span.1.max(span.1);
                            }
                            stray_token = Some((span.0, preceding));
                        }
                    }
                    occurrences.push(AttrOccurrence {
                        name: candidate[token_start..token_end].to_string(),
                        value: None,
                        span,
                        has_eq: true,
                        unrecovered: false,
                        terminal: false,
                    });
                    continue;
                }
                if name_start >= name_end {
                    continue;
                }
                // The element name itself, read back when a
                // non-XML-whitespace separator follows it
                // (`<x\u{a0}>` suffix rescan), is not a bare
                // attribute occurrence.
                if !has_eq && name_start <= 1 && candidate.starts_with('<') {
                    continue;
                }
                if consumed_any(
                    &consumed,
                    &mut consumed_head,
                    &mut consumed_pruned_at,
                    name_start,
                    |from, to| from < name_start && name_start < to,
                ) {
                    continue;
                }
                let name = candidate[name_start..name_end].to_string();
                let mut recovered = Vec::new();
                // The occurrence ends after its unquoted value
                // token, or at the `=` when the value position is
                // the next attribute (recovered below) or missing.
                let mut span_end = name_end;
                if has_eq {
                    span_end = pos.min(candidate.len());
                    // Back over whitespace between `=` and the
                    // value position: the span ends at the `=`
                    // unless an unquoted token follows.
                    let mut eq_end = span_end;
                    while eq_end > name_end
                        && candidate[..eq_end].ends_with(|c: char| c.is_whitespace())
                    {
                        eq_end -= candidate[..eq_end].chars().last().unwrap().len_utf8();
                    }
                    span_end = eq_end;
                    if unquoted && depth < 32 {
                        // The iterator consumed the rest as this
                        // occurrence's value. When the value
                        // position starts another attribute with a
                        // quoted value (`name= name='good'`), retry
                        // the scan from there as bare attribute
                        // text and ignore the iterator's remaining
                        // items, which are recovery noise from the
                        // consumed text. An unquoted token that
                        // merely contains `=` (`name=foo=bar`) is
                        // this occurrence's value, not a recovery.
                        let value_at = pos.min(candidate.len());
                        // Judged on the assignment prefix alone:
                        // bounding the whole rest first rescanned
                        // the tag for every malformed occurrence,
                        // quadratic in a tag full of `x= `. An
                        // assignment prefix carries no `<` before
                        // its quote, so the decision cannot cross
                        // into a child; the retry text itself is
                        // bounded below, once.
                        let rest = &candidate[value_at..];
                        // The retry starts at the value position
                        // when it is itself the next attribute, or
                        // after an unquoted token carrying a quote
                        // (`b=don't c='unclosed>`): the iterator
                        // tracks that apostrophe as a quote opener,
                        // so its remaining items are shifted noise
                        // (`unclosed` listed as a name) and the
                        // following attribute is recovered by
                        // rescanning from it instead.
                        let retry_at = if starts_attribute_assignment(rest) {
                            Some(value_at)
                        } else {
                            let token_len = rest
                                .char_indices()
                                .find(|(_, c)| c.is_whitespace() || matches!(c, '>' | '<'))
                                .map(|(at, _)| at)
                                .unwrap_or(rest.len());
                            let after = &rest[token_len..];
                            let skipped = after.len()
                                - after.trim_start_matches(|c: char| c.is_whitespace()).len();
                            (rest[..token_len].contains(['\'', '"'])
                                && skipped > 0
                                && starts_attribute_assignment(&after[skipped..]))
                            .then_some(value_at + token_len + skipped)
                        };
                        if let Some(retry_at) = retry_at {
                            if retry_at > value_at {
                                span_end = retry_at
                                    - candidate[..retry_at]
                                        .chars()
                                        .rev()
                                        .take_while(|c| c.is_whitespace())
                                        .map(|c| c.len_utf8())
                                        .sum::<usize>();
                            }
                            let rest = &candidate[retry_at..];
                            let rest = &rest[..bare_attr_bound(rest)];
                            let rest = rest.trim_end_matches(['>', '/']);
                            let mut occurrence = AttrOccurrence {
                                name,
                                value: None,
                                span: (
                                    map(occurrence_start(candidate, name_start, offset)),
                                    map(span_end),
                                ),
                                has_eq,
                                unrecovered: false,
                                terminal: false,
                            };
                            if let Some((stray_start, _)) = stray_token.take() {
                                occurrence.span.0 = occurrence.span.0.min(stray_start);
                            }
                            occurrences.push(occurrence);
                            // The retry candidate carries the
                            // caller's text from the value position;
                            // its offset maps spans back.
                            let retry = format!("<x {rest}>");
                            let mut recovered = Vec::new();
                            scan_candidate_attributes(
                                &retry,
                                CandidateScan {
                                    offset: 3,
                                    tag_len: rest.len(),
                                    depth: depth + 1,
                                    repaired,
                                    synthetic_close: true,
                                    synthetic_suffix: 1,
                                },
                                &mut recovered,
                            );
                            for mut occurrence in recovered {
                                occurrence.span.0 = if occurrence.span.0 == 0 {
                                    map(occurrence_start(candidate, retry_at, offset))
                                } else {
                                    occurrence.span.0 + map(retry_at)
                                };
                                occurrence.span.1 += map(retry_at);
                                if let Some(value) = &mut occurrence.value {
                                    value.0 += map(retry_at);
                                    value.1 += map(retry_at);
                                }
                                occurrences.push(occurrence);
                            }
                            return;
                        }
                    }
                    // The unquoted run belongs to the occurrence:
                    // `name=bad` removes whole, and so do the
                    // tokens that dangle off it — a slash in the
                    // run (`name=bad/other='v'`), a
                    // non-XML-whitespace separator in the value
                    // position (`name=\u{a0}'good'`), and following
                    // whitespace-separated tokens that start with
                    // `=` or a quote (`name=bad =other`,
                    // `name=bad 'good'`), repeatedly. The run
                    // stops at whitespace of any kind before an
                    // ordinary token, at the tag close, and at
                    // a bare `<`: a following attribute is
                    // preserved, never consumed.
                    let mut end = pos.min(candidate.len());
                    // A bare token after a dangling `=` token
                    // (`name= = bad name='good'`) dangles with it,
                    // unless it is the next attribute assignment
                    // (`name= = other='v'` preserves `other`).
                    loop {
                        let token_start = end;
                        // A quoted section in the token runs to
                        // its matching quote, whitespace inside
                        // included, so a dangling `' junk '` or
                        // `=other='a b'` is taken whole.
                        end = unquoted_token_end(candidate, end);
                        let dangling_eq = candidate[token_start..end].starts_with('=')
                            && !candidate[token_start..end].contains(['\'', '"']);
                        let mut look = end;
                        while look < candidate.len() {
                            let c = candidate[look..].chars().next().unwrap();
                            if !c.is_whitespace() {
                                break;
                            }
                            look += c.len_utf8();
                        }
                        if look > end
                            && candidate[look..].chars().next().is_some_and(|c| {
                                matches!(c, '=' | '\'' | '"')
                                    || (dangling_eq
                                        && !starts_attribute_assignment(&candidate[look..]))
                            })
                        {
                            end = look;
                            continue;
                        }
                        break;
                    }
                    if end > pos {
                        span_end = end;
                    }
                    // A remainder separated from the run only
                    // by non-XML whitespace
                    // (`junk=bad\u{a0}more='x'`) is inside the
                    // iterator's XML-whitespace recovery
                    // swallow, so it yields no item of its
                    // own: rescan it like the nameless-token
                    // tail, or it is absorbed unseen and a
                    // neighbor removal deletes it. An
                    // XML-whitespace-separated remainder is
                    // the iterator's own next item.
                    let mut look = end;
                    while look < candidate.len() {
                        let c = candidate[look..].chars().next().unwrap();
                        if !c.is_whitespace() || matches!(c, ' ' | '\t' | '\r' | '\n') {
                            break;
                        }
                        look += c.len_utf8();
                    }
                    if look > end
                        && candidate[look..]
                            .chars()
                            .next()
                            .is_some_and(|c| !matches!(c, '>' | '<'))
                    {
                        // The tail is the iterator's whole
                        // recovery region, not one token:
                        // `junk=bad\u{a0}more=bad\u{a0}more2='x'`
                        // swallows both remainders.
                        let recovery_end = candidate[look..]
                            .char_indices()
                            .find(|(_, c)| matches!(c, ' ' | '\t' | '\r' | '\n' | '>'))
                            .map(|(at, _)| look + at)
                            .unwrap_or(candidate.len());
                        let tail_end = assignment_token_end(candidate, look).max(recovery_end);
                        if tail_end > look && depth >= 32 {
                            span_end =
                                look + candidate[look..tail_end].trim_end_matches(['>', '/']).len();
                        } else if tail_end > look {
                            let tail = &candidate[look..tail_end];
                            let tail = tail.trim_end_matches(['>', '/']);
                            if !tail.is_empty() {
                                let retry = format!("<x {tail}>");
                                scan_candidate_attributes(
                                    &retry,
                                    CandidateScan {
                                        offset: 3,
                                        tag_len: tail.len(),
                                        depth: depth + 1,
                                        repaired,
                                        synthetic_close: true,
                                        synthetic_suffix: 1,
                                    },
                                    &mut recovered,
                                );
                                for occurrence in &mut recovered {
                                    occurrence.span.0 = if occurrence.span.0 == 0 {
                                        map(occurrence_start(candidate, look, offset))
                                    } else {
                                        occurrence.span.0 + map(look)
                                    };
                                    occurrence.span.1 += map(look);
                                    if let Some(value) = &mut occurrence.value {
                                        value.0 += map(look);
                                        value.1 += map(look);
                                    }
                                }
                                consumed.push((end, tail_end));
                            }
                        }
                    }
                } else {
                    // A bare name followed by a quoted token
                    // (`name 'good'`): the token dangles off the
                    // occurrence the same way.
                    let mut look = name_end;
                    while look < candidate.len() {
                        let c = candidate[look..].chars().next().unwrap();
                        if !c.is_whitespace() {
                            break;
                        }
                        look += c.len_utf8();
                    }
                    if look > name_end
                        && candidate[look..]
                            .chars()
                            .next()
                            .is_some_and(|c| matches!(c, '\'' | '"'))
                    {
                        // The quoted token whole, whitespace
                        // inside included (`name ' junk '`).
                        span_end = unquoted_token_end(candidate, look);
                    }
                }
                if span_end > name_start {
                    consumed.push((name_start, span_end));
                }
                let mut occurrence = AttrOccurrence {
                    name,
                    value: None,
                    span: (
                        map(occurrence_start(candidate, name_start, offset)),
                        map(span_end),
                    ),
                    has_eq,
                    unrecovered: false,
                    terminal: false,
                };
                if let Some((stray_start, _)) = stray_token.take() {
                    occurrence.span.0 = occurrence.span.0.min(stray_start);
                }
                occurrences.push(occurrence);
                occurrences.extend(recovered);
            }
        }
    }
}

/// The raw slice of attribute `name` in a tag's text, quotes stripped
/// and nothing else done: no unescaping, no blank rule. The one scan
/// `find_attr` and `tag_attr` share — the readers differ only in what
/// they do with the slice (unescape it, or hand it back raw), never in
/// how they find it. The name must match exactly, so `project=` does
/// not match `target_project=`, and a `name=` inside an earlier
/// attribute's value does not match either. Whitespace around `=` is
/// allowed, either quote style works, and a malformed occurrence (an
/// unquoted or missing value) is skipped, not fatal — a later
/// well-formed occurrence is still found, and the first well-formed
/// occurrence wins. None when the attribute is absent or malformed
/// throughout.
pub(crate) fn find_attr_raw<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    if name.is_empty() {
        return None;
    }
    let occurrence = scan_attributes(tag)
        .into_iter()
        .find(|occurrence| occurrence.name == name && occurrence.value.is_some())?;
    let (start, end) = occurrence.value?;
    tag.get(start..end)
}

/// The attribute names on a tag's text, in order, without
/// duplicates. A name inside an earlier attribute's value is not an
/// attribute. A malformed occurrence with an `=` carries its name:
/// the unmodeled-content gate must see it, or a typed rewrite would
/// drop it silently. A bare name with no `=` is not an attribute.
pub(crate) fn xml_attr_names(tag: &str) -> Vec<String> {
    // Deduplication through a set, not a scan of the names so
    // far: a tag with thousands of attributes listed quadratically.
    let occurrences = scan_attributes(tag);
    let mut seen: HashSet<&str> = HashSet::new();
    let mut names: Vec<String> = Vec::new();
    for occurrence in &occurrences {
        if occurrence.has_eq && seen.insert(occurrence.name.as_str()) {
            names.push(occurrence.name.clone());
        }
    }
    names
}

/// Resolve one XML general reference (`amp`, `#115`, `#x62`) to
/// its text, through the library's entity table for the named
/// references. An unknown or invalid reference is malformed
/// metadata, never silently dropped text: a signed character
/// reference (`&#+65;`) is not an XML reference, and a code point
/// that is not an XML 1.0 character resolves to nothing.
pub(crate) fn xml_resolve_general_ref(name: &str) -> Option<String> {
    if let Some(named) = resolve_xml_entity(name) {
        return Some(named.to_string());
    }
    let code = if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
        if hex.is_empty() || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()?
    } else {
        let decimal = name.strip_prefix('#')?;
        if decimal.is_empty() || !decimal.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        decimal.parse::<u32>().ok()?
    };
    if !matches!(code, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF) {
        return None;
    }
    char::from_u32(code).map(|c| c.to_string())
}

/// Whether every `&` in a raw attribute value starts a resolvable
/// entity or character reference. An unknown reference must not
/// pass through unescaping as fabricated text.
pub(crate) fn xml_valid_entity_refs(value: &str) -> bool {
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        let after = &rest[at + 1..];
        let Some(end) = after.find(';') else {
            return false;
        };
        if xml_resolve_general_ref(&after[..end]).is_none() {
            return false;
        }
        rest = &after[end + 1..];
    }
    true
}

/// True when an attribute occurrence is not an attribute the
/// judging path reads: the element name a bare attribute text may
/// be preceded by, and the empty-element slash at the end of a
/// tag. Everything else the scan lists is judged.
fn attr_occurrence_ignored(tag: &str, index: usize, occurrence: &AttrOccurrence) -> bool {
    // A slash token is the empty-element mark however spaced
    // or repeated, or a stray token abutting the name: the
    // walk reads those shapes as the element, so the
    // attribute judging does not refuse them either.
    if !occurrence.name.is_empty() && occurrence.name.bytes().all(|byte| byte == b'/') {
        return true;
    }
    index == 0
        && occurrence.value.is_none()
        && !occurrence.has_eq
        && tag.starts_with(&occurrence.name)
        && tag[occurrence.name.len()..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || c == '/' || c == '>')
}

/// Whether a tag's attribute text carries a duplicate attribute
/// name or a malformed occurrence: a bare or unquoted attribute,
/// a stray token, an unrecovered or terminal occurrence, an
/// invalid name, a non-XML-whitespace separator, or an assignment
/// abutting the previous occurrence. The scan recovers those
/// shapes so a following attribute stays readable; a parser
/// judging the tag refuses them instead of reading first-wins,
/// so the recovery never fabricates a value.
pub(crate) fn xml_tag_has_duplicate_or_malformed_attr(tag: &str) -> bool {
    let occurrences = scan_attributes(tag);
    let mut seen: HashSet<&str> = HashSet::new();
    let mut previous_end: Option<usize> = None;
    for (index, occurrence) in occurrences.iter().enumerate() {
        if attr_occurrence_ignored(tag, index, occurrence) {
            continue;
        }
        // The whitespace before the name is the separator: a
        // non-XML whitespace there is a malformed tag the walk
        // refuses, and no separator at all after the previous
        // occurrence is the same.
        let separator = &tag[occurrence.span.0..];
        let separator = &separator[..separator
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(separator.len())];
        if separator
            .chars()
            .any(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
            || previous_end.is_some_and(|end| {
                occurrence.span.0 < end || (occurrence.span.0 == end && separator.is_empty())
            })
            || occurrence.unrecovered
            || occurrence.terminal
            || occurrence.value.is_none()
            || !is_valid_name(&occurrence.name)
            || !seen.insert(occurrence.name.as_str())
        {
            return true;
        }
        previous_end = Some(occurrence.span.1);
    }
    false
}

/// The raw values of every well-formed occurrence of attribute
/// `name` in a tag's text, in order. A malformed occurrence is
/// skipped, as in [`find_attr_raw`]; a caller that judges the tag
/// refuses duplicates through
/// [`xml_tag_has_duplicate_or_malformed_attr`] first.
pub(crate) fn xml_attr_values<'a>(tag: &'a str, name: &str) -> Vec<&'a str> {
    if name.is_empty() {
        return Vec::new();
    }
    scan_attributes(tag)
        .into_iter()
        .filter(|occurrence| occurrence.name == name)
        .filter_map(|occurrence| occurrence.value)
        .filter_map(|(start, end)| tag.get(start..end))
        .collect()
}

/// Every attribute of a tag as `(name, raw value)`, in order, or
/// None when the tag carries a duplicate or malformed occurrence
/// (see [`xml_tag_has_duplicate_or_malformed_attr`]): the judging
/// form of the attribute scan, for a parser that models the
/// whole attribute set.
pub(crate) fn xml_tag_attributes(tag: &str) -> Option<Vec<(String, String)>> {
    if xml_tag_has_duplicate_or_malformed_attr(tag) {
        return None;
    }
    let mut attributes = Vec::new();
    for (index, occurrence) in scan_attributes(tag).into_iter().enumerate() {
        if attr_occurrence_ignored(tag, index, &occurrence) {
            continue;
        }
        let (start, end) = occurrence.value?;
        attributes.push((occurrence.name, tag.get(start..end)?.to_string()));
    }
    Some(attributes)
}

pub(crate) fn find_attr(tag: &str, name: &str) -> Option<String> {
    let raw = find_attr_raw(tag, name)?;
    // The blank rule runs on the unescaped value: `&#32;` is a space
    // once read, so it is absent like a literal one — the same rule
    // `tag_attr` applies, so blank means absent whichever reader a
    // parser uses. The value is unescaped once, then the blank check
    // and the return share it.
    let value = xml_unescape(raw);
    if xml_attr_blank(&value) {
        return None;
    }
    Some(value)
}

/// XML whitespace, one definition per domain. Stated once here — no
/// other helper defines XML whitespace. Attribute values use
/// Unicode whitespace (`str::trim`): a whitespace-only value is
/// blank, and NBSP counts as whitespace. Element content uses only
/// the four XML whitespace characters (space, tab, CR, LF), so NBSP
/// between children is character data, not formatting. The attribute
/// side is the rule for `tag_attr`, `find_attr`, `xml_attr_non_blank`, and the
/// remote-parser optional-attribute reads.
pub(crate) fn xml_attr_blank(value: &str) -> bool {
    value.trim().is_empty()
}

/// Whether `text` is blank in the element-content sense: the four
/// XML whitespace characters only (see `xml_attr_blank` for the
/// split — NBSP is character data here, not whitespace).
pub(crate) fn xml_content_blank(text: &str) -> bool {
    text.chars().all(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

/// Unescape XML text or an attribute value: the five entities
/// [`xml_escape`] produces, plus numeric character references
/// (`&#65;`, `&#x41;`, `&#X41;`). Anything else is left verbatim: an
/// unknown entity or a bare `&` is a server response the library
/// does not understand, and passing it through beats inventing a
/// character. That includes non-standard reference spellings the
/// former hand-rolled decoder accepted — `&#0;` (NUL is not an XML
/// character) and signed numbers (`&#+65;`, `&#x+41;`) stay
/// verbatim, deliberately stricter: only the standard spellings
/// decode. The library decodes; the splice around its errors is
/// what keeps the unrecognized parts verbatim, and an
/// unterminated entity resumes after the `;` it consumed instead
/// of poisoning the rest of the string (`&foo&#65; &#66;` keeps
/// the first part verbatim and still decodes `B`).
pub(crate) fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        match quick_xml::escape::unescape_with(rest, resolve_xml_entity) {
            Ok(unescaped) => {
                out.push_str(&unescaped);
                return out;
            }
            Err(EscapeError::UnrecognizedEntity(range, entity)) => {
                // `range` covers the entity name; the `&` sits just
                // before it and the `;` just after. The prefix
                // before the `&` decodes cleanly — this entity is
                // the first thing the library refused.
                let amp = range.start - 1;
                if let Ok(prefix) =
                    quick_xml::escape::unescape_with(&rest[..amp], resolve_xml_entity)
                {
                    out.push_str(&prefix);
                }
                out.push('&');
                out.push_str(&entity);
                out.push(';');
                rest = &rest[range.end + 1..];
            }
            Err(EscapeError::UnterminatedEntity(range)) => {
                if let Ok(prefix) =
                    quick_xml::escape::unescape_with(&rest[..range.start], resolve_xml_entity)
                {
                    out.push_str(&prefix);
                }
                // The library reports the whole tail as the
                // unterminated entity, but the entity it consumed
                // ends at the first `;`: keep that much verbatim
                // and resume after it, so a later reference still
                // decodes. No `;` at all is a verbatim tail.
                match rest[range.start..].find(';') {
                    Some(rel) => {
                        let semi = range.start + rel;
                        out.push_str(&rest[range.start..=semi]);
                        rest = &rest[semi + 1..];
                    }
                    None => {
                        out.push_str(&rest[range.start..]);
                        return out;
                    }
                }
            }
            Err(_) => {
                // An invalid character reference carries no range.
                // Find the first `&#...;` the library refuses: an
                // uppercase `&#X41;` decodes here, anything else
                // (a non-character, a bad number) stays verbatim.
                let Some((amp, semi)) = first_bad_char_ref(rest) else {
                    out.push_str(rest);
                    return out;
                };
                if let Ok(prefix) =
                    quick_xml::escape::unescape_with(&rest[..amp], resolve_xml_entity)
                {
                    out.push_str(&prefix);
                }
                let entity = &rest[amp + 2..semi];
                match entity
                    .strip_prefix('X')
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .and_then(char::from_u32)
                {
                    Some(c) => out.push(c),
                    None => out.push_str(&rest[amp..=semi]),
                }
                rest = &rest[semi + 1..];
            }
        }
    }
}

/// The span of the first character reference in `s` that the library
/// refuses to decode, as the offsets of its `&` and `;`.
fn first_bad_char_ref(s: &str) -> Option<(usize, usize)> {
    let mut from = 0;
    while let Some(rel) = s[from..].find("&#") {
        let amp = from + rel;
        let semi_rel = s[amp..].find(';')?;
        let semi = amp + semi_rel;
        if quick_xml::escape::unescape_with(&s[amp..=semi], resolve_xml_entity).is_err() {
            return Some((amp, semi));
        }
        from = semi + 1;
    }
    None
}

/// Escape text for an XML element or attribute value: the five XML
/// specials, as the library escapes them. A carriage return
/// escapes as `&#13;` rather than staying raw: a raw CR in XML
/// text normalizes to LF when the document is read back, so the
/// reference is the spelling that round-trips.
pub(crate) fn xml_escape(s: &str) -> String {
    quick_xml::escape::escape(s).into_owned()
}

/// Whether a processing instruction's target is reserved: a
/// target starting with `xml` (any case) is not misc and not a
/// prolog, except the exact `xml-stylesheet` target, the
/// standard exception every root judge accepts alike. Judged
/// on bytes: a multibyte target's third byte need not be a
/// char boundary, and slicing it panics.
fn pi_target_reserved(raw: &str) -> bool {
    let target = raw
        .strip_prefix("<?")
        .unwrap_or(raw)
        .split(|c: char| c.is_whitespace() || c == '?')
        .next()
        .unwrap_or_default();
    xml_pi_name_reserved(target)
}

/// Whether a processing-instruction target name is reserved:
/// see [`pi_target_reserved`].
pub(crate) fn xml_pi_name_reserved(target: &str) -> bool {
    !target.eq_ignore_ascii_case("xml-stylesheet")
        && target
            .as_bytes()
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"xml"))
}

/// Whether a DOCTYPE carries an internal subset: a `[`
/// outside a quoted literal. The subset's entities could
/// spell values the document does not plainly carry, so a
/// root judge refuses it; a plain DOCTYPE is misc, and a
/// bracket inside a quoted literal is literal text.
fn doctype_has_internal_subset(raw: &str) -> bool {
    let mut quote: Option<char> = None;
    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '[' => return true,
            None => {}
        }
    }
    false
}

/// Whether `inner` carries more than one `<name>` element,
/// beside the first or nested inside it, through the shared
/// descendant walk: an element hidden in a comment or CDATA
/// section does not count, and a nested second singleton is
/// a duplicate, not part of the outer element whole. None
/// when the element is malformed. The singleton rule every
/// single-value reader judges through, so the nested shape
/// is refused the same way everywhere.
pub(crate) fn xml_has_duplicate_descendant(inner: &str, name: &str) -> Option<bool> {
    let spans = xml_descendant_spans(inner, name).ok()?;
    if spans.len() > 1 {
        return Some(true);
    }
    let Some(&(_, tag_end, close_start, _, self_closing)) = spans.first() else {
        return Some(false);
    };
    if self_closing {
        return Some(false);
    }
    let nested = xml_descendant_spans(&inner[tag_end..close_start], name).ok()?;
    Some(!nested.is_empty())
}

/// The root element's span of `text`, with XML misc (whitespace, comments,
/// processing instructions) around it skipped — the strict parser rejects
/// anything but a prolog before the root. Unplaceable input returns
/// unchanged; the skipped misc is dropped, so only read-only callers
/// may use this.
pub(crate) fn strip_xml_misc_around_root(text: &str) -> &str {
    fn skip_misc(walk: &mut EventWalk<'_>, text: &str) -> Option<(usize, usize, Event<'static>)> {
        loop {
            let (start, end, event) = match walk.next_event()? {
                Ok(found) => found,
                Err(_) => return None,
            };
            match event {
                WalkEvent::Event(Event::Text(_) | Event::GeneralRef(_))
                    if xml_content_blank(&text[start..end]) =>
                {
                    continue;
                }
                WalkEvent::Event(Event::Comment(_)) => continue,
                // A reserved PI target is not misc to skip, and
                // a declaration is only a declaration at the
                // very start: both leave the input unplaceable
                // for the strict parser to refuse.
                WalkEvent::Event(Event::PI(_)) if !pi_target_reserved(&text[start..end]) => {
                    continue;
                }
                WalkEvent::Event(Event::Decl(_)) if start <= '\u{feff}'.len_utf8() => continue,
                WalkEvent::Event(event) => return Some((start, end, event.into_owned())),
                // Markup, a bare fragment, or an invalid tag before
                // the root is not misc to skip: the input is
                // unplaceable and the strict parser refuses it.
                _ => return None,
            }
        }
    }
    let mut walk = EventWalk::new(text);
    let Some((root_start, tag_end, root)) = skip_misc(&mut walk, text) else {
        return text;
    };
    let root_end = match &root {
        Event::Empty(start) if is_valid_name(start.name().as_ref()) && !tag_has_bare_lt(start) => {
            tag_end
        }
        Event::Start(start) if is_valid_name(start.name().as_ref()) && !tag_has_bare_lt(start) => {
            match scan_element_end(&mut walk, start.name().as_ref()) {
                ScanElementEnd::End { end, .. } => end,
                _ => return text,
            }
        }
        _ => return text,
    };
    // Only misc may follow the root.
    loop {
        match walk.next_event() {
            None => return &text[root_start..root_end],
            Some(Ok((start, end, WalkEvent::Event(Event::Text(_) | Event::GeneralRef(_)))))
                if xml_content_blank(&text[start..end]) => {}
            Some(Ok((_, _, WalkEvent::Event(Event::Comment(_))))) => {}
            Some(Ok((start, end, WalkEvent::Event(Event::PI(_)))))
                if !pi_target_reserved(&text[start..end]) => {}
            _ => return text,
        }
    }
}

/// The root element of a document, as the shared walk judges it:
/// the opening tag's attribute text (between the root name and
/// `>`) and, unless the root is self-closing, its inner XML.
pub(crate) struct XmlRoot<'a> {
    /// The attribute text after the root name.
    pub(crate) open_tag: &'a str,
    /// The inner XML, or None for a self-closing root.
    pub(crate) inner: Option<&'a str>,
    /// True when the root is the empty-element form.
    pub(crate) self_closing: bool,
}

/// The `<{root}>` document in `body`, or None when `body` is not
/// that document: XML misc (whitespace, comments, processing
/// instructions, a declaration, a DOCTYPE without an internal
/// subset) may precede the root
/// and whitespace, comments, and processing instructions may
/// follow it, and nothing else may stand outside it. A root
/// hidden in a comment or CDATA section, nested in another root,
/// truncated, or followed by junk is refused, never read as the
/// document — the one envelope every root-document parser judges
/// through, instead of a search for the root's opening text.
pub(crate) fn xml_root_element<'a>(body: &'a str, root: &str) -> Option<XmlRoot<'a>> {
    // A reserved PI target is not misc to skip, a declaration
    // is only a declaration at the very start of the document
    // (after a BOM), and a DOCTYPE internal subset refuses:
    // see `pi_target_reserved` and `doctype_has_internal_subset`.
    let pi_reserved = |start: usize, end: usize| pi_target_reserved(&body[start..end]);
    let mut walk = EventWalk::new(body);
    let (start, tag_end, self_closing) = loop {
        let (start, end, event) = match walk.next_event()? {
            Ok(found) => found,
            Err(_) => return None,
        };
        match event {
            WalkEvent::Event(Event::Text(_) | Event::GeneralRef(_))
                if xml_content_blank(&body[start..end]) =>
            {
                continue;
            }
            WalkEvent::Event(Event::Decl(_)) if start <= '\u{feff}'.len_utf8() => continue,
            WalkEvent::Event(Event::PI(_)) if !pi_reserved(start, end) => continue,
            WalkEvent::Event(Event::Comment(_)) => continue,
            WalkEvent::Event(Event::DocType(_))
                if !doctype_has_internal_subset(&body[start..end]) =>
            {
                continue;
            }
            WalkEvent::Event(Event::Empty(open))
                if open.name().as_ref() == root && !tag_has_bare_lt(&open) =>
            {
                break (start, end, true);
            }
            WalkEvent::Event(Event::Start(open))
                if open.name().as_ref() == root && !tag_has_bare_lt(&open) =>
            {
                break (start, end, false);
            }
            _ => return None,
        }
    };
    let open_tag = &body[start + 1 + root.len()..tag_end - 1];
    // A duplicate or malformed root attribute refuses at the
    // envelope: no root-document reader reads it first-wins.
    if xml_tag_has_duplicate_or_malformed_attr(open_tag) {
        return None;
    }
    let inner = if self_closing {
        None
    } else {
        match scan_element_end(&mut walk, root) {
            ScanElementEnd::End { close_start, .. } => Some(&body[tag_end..close_start]),
            _ => return None,
        }
    };
    // Only misc may follow the root.
    loop {
        match walk.next_event() {
            None => {
                return Some(XmlRoot {
                    open_tag,
                    inner,
                    self_closing,
                });
            }
            Some(Ok((start, end, WalkEvent::Event(Event::Text(_) | Event::GeneralRef(_)))))
                if xml_content_blank(&body[start..end]) => {}
            Some(Ok((start, end, WalkEvent::Event(Event::PI(_))))) if !pi_reserved(start, end) => {}
            Some(Ok((_, _, WalkEvent::Event(Event::Comment(_))))) => {}
            _ => return None,
        }
    }
}

/// The body with comments, processing instructions, and the XML
/// declaration removed, as the shared walk classifies them: a
/// comment opener inside a quoted attribute value is value text
/// and survives, a CDATA section is kept as its escaped text so
/// markup inside it cannot fabricate elements and legitimate
/// text survives, and an unterminated construct drops the rest —
/// what it hides is inside it, not after it. Hand scanners that
/// search the result for element tags must not read commented
/// markup as real rows.
pub(crate) fn xml_strip_markup(body: &str) -> Cow<'_, str> {
    if !body.contains("<!--") && !body.contains("<![CDATA[") && !body.contains("<?") {
        return Cow::Borrowed(body);
    }
    let mut out = String::with_capacity(body.len());
    let mut walk = EventWalk::new(body);
    loop {
        let (start, end, event) = match walk.next_event() {
            None => break,
            Some(Ok(found)) => found,
            // An unterminated construct is opaque to the end of
            // the input.
            Some(Err(_)) => break,
        };
        match event {
            // A construct inside a tag, or an empty tag, is
            // malformed content the search judges: stripping the
            // comment out of it would clean it into a tag the
            // walk refused, so the body stands as written.
            WalkEvent::InvalidTag | WalkEvent::EmptyTag => return Cow::Borrowed(body),
            WalkEvent::Event(Event::Comment(_) | Event::PI(_) | Event::Decl(_)) => {}
            WalkEvent::Event(Event::CData(_)) => {
                let raw = &body[start..end];
                let content = raw
                    .strip_prefix("<![CDATA[")
                    .and_then(|rest| rest.strip_suffix("]]>"))
                    .unwrap_or(raw);
                for ch in content.chars() {
                    match ch {
                        '&' => out.push_str("&amp;"),
                        '<' => out.push_str("&lt;"),
                        '>' => out.push_str("&gt;"),
                        _ => out.push(ch),
                    }
                }
            }
            _ => out.push_str(&body[start..end]),
        }
    }
    Cow::Owned(out)
}

/// Scan from just past an element's open tag to just past its close
/// tag, honouring nesting. A close tag that matches an open element
/// on the stack closes everything up to it — inner mismatched
/// nesting (`<download><archfilter>x</download>`) is the leniency
/// the OBS response fixtures pin, and the descendant search, which
/// tracks its own stack, is where an ancestor close over the
/// searched element is judged. A close tag matching nothing open
/// is ignored, as the former scanner ignored it. None when the
/// element never closes or a construct inside it cannot be scanned.
/// Why an element scan did not find its end: it never closes (or
/// a construct inside it cannot be scanned), or a declaration or
/// DOCTYPE nested inside it refuses the element outright.
enum ScanElementEnd {
    /// The element closed: its close tag starts at
    /// `close_start` and the element ends just past it at `end`.
    End {
        close_start: usize,
        end: usize,
    },
    Unterminated,
    /// A construct inside the element never terminated, named
    /// with its offset, so the refusal names the construct
    /// that failed instead of the element around it.
    UnterminatedConstruct(&'static str, usize),
    Declaration,
}

fn scan_element_end(walk: &mut EventWalk<'_>, name: &str) -> ScanElementEnd {
    // The open-element stack, with each name's nearest open index
    // linked so a close tag finds its element in one lookup: a
    // scan back over the stack per close tag is quadratic in a
    // deeply nested document full of mismatched closes.
    let mut stack: Vec<String> = vec![name.to_string()];
    let mut prev: Vec<Option<usize>> = vec![None];
    let mut top: HashMap<String, usize> = HashMap::from([(name.to_string(), 0)]);
    loop {
        let (event_start, end, event) = match walk.next_event() {
            Some(Ok(found)) => found,
            Some(Err(at)) => {
                return ScanElementEnd::UnterminatedConstruct(
                    unterminated_construct_name(&walk.xml[at..]),
                    at,
                );
            }
            None => return ScanElementEnd::Unterminated,
        };
        match event {
            WalkEvent::Event(Event::Start(start)) => {
                let qname = start.name();
                let nested = qname.as_ref();
                if !is_valid_name(nested) || tag_has_bare_lt(&start) {
                    // A bare `<` in element text, scanned as a tag
                    // with no valid name: it is character data, so
                    // resume past it and keep looking for the close
                    // tag it may have swallowed.
                    walk.resume_at(event_start + 1);
                    continue;
                }
                let index = stack.len();
                match top.get_mut(nested) {
                    Some(slot) => prev.push(Some(std::mem::replace(slot, index))),
                    None => {
                        top.insert(nested.to_string(), index);
                        prev.push(None);
                    }
                }
                stack.push(nested.to_string());
            }
            WalkEvent::Event(Event::Empty(start)) => {
                if !is_valid_name(start.name().as_ref()) || tag_has_bare_lt(&start) {
                    walk.resume_at(event_start + 1);
                }
            }
            WalkEvent::Event(Event::End(close)) => {
                let qname = close.name();
                let close = qname.as_ref();
                if let Some(&at) = top.get(close) {
                    while stack.len() > at {
                        let drained = stack.pop().unwrap();
                        match prev.pop().unwrap() {
                            Some(previous) => {
                                top.insert(drained, previous);
                            }
                            None => {
                                top.remove(&drained);
                            }
                        }
                    }
                    if stack.is_empty() {
                        return ScanElementEnd::End {
                            close_start: event_start,
                            end,
                        };
                    }
                }
            }
            // A declaration or DOCTYPE nested inside the element
            // is not content an edit can preserve, at any depth:
            // the element does not scan, so the strict parser
            // refuses it exactly as it refuses a direct child.
            WalkEvent::Event(Event::Decl(_) | Event::DocType(_)) => {
                return ScanElementEnd::Declaration;
            }
            // Other markup, a bare fragment, and an invalid or
            // empty tag inside the element are character data the
            // raw span preserves: the walk has already resumed
            // past the `<` (or the whole construct), so the close
            // tag after it still closes the element. A title
            // carrying `</ b`, `<!x>`, or `<![CDATA` with no
            // bracket reads verbatim, as it always did.
            _ => {}
        }
    }
}

/// Remove attribute occurrence spans from a root open tag. A
/// removal that would join the element name or a previous
/// attribute directly to what follows (`name='good'other='v'`
/// losing `name`, `name=other='v'` losing the malformed `name`)
/// leaves one separator space instead, so the following attribute
/// stays an attribute rather than part of the element name.
fn remove_attr_spans(root_open: &mut String, mut spans: Vec<(usize, usize)>) {
    spans.sort_unstable();
    // Merge overlapping spans: one removal, judged on the text
    // around the whole of it.
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        match merged.last_mut() {
            Some((_, last_end)) if start <= *last_end => {
                *last_end = (*last_end).max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    for (start, end) in merged.into_iter().rev() {
        let before = root_open[..start].chars().last();
        let after = root_open[end..].chars().next();
        // Only XML whitespace separates what follows: a
        // non-XML separator left directly after the element
        // name does not separate in a start tag, so the join
        // space goes in before it as well.
        let joins = before.is_some_and(|c| !c.is_whitespace())
            && after.is_some_and(|c| !matches!(c, ' ' | '\t' | '\r' | '\n' | '>'));
        root_open.replace_range(start..end, if joins { " " } else { "" });
    }
}

/// The fragment an append or replace stores: surrounding XML
/// whitespace and a leading BOM are not part of the element, so
/// neither is embedded mid-document on render.
fn fragment_element(xml: &str) -> &str {
    xml.trim_matches([' ', '\t', '\r', '\n'])
        .trim_start_matches('\u{feff}')
        .trim_matches([' ', '\t', '\r', '\n'])
}

impl XmlDoc {
    /// Parse `xml` into a document. An optional prolog (the XML
    /// declaration or one processing instruction, followed by XML
    /// whitespace) is skipped; anything else malformed (an unclosed
    /// tag, a mismatched close, junk after the root, a DOCTYPE or a
    /// second declaration inside the root) is an error. Only the
    /// four XML whitespace characters are formatting around the
    /// root: NBSP there is junk, not whitespace.
    pub(crate) fn parse(xml: &str) -> Result<XmlDoc, GeectlError> {
        let malformed = |what: &str| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS XML document: {what}"),
            )
        };
        let text = xml
            .trim_start_matches('\u{feff}')
            .trim_matches([' ', '\t', '\r', '\n']);
        let mut walk = EventWalk::new(text);
        let mut event = walk.next_event();
        // An optional prolog: the declaration or one processing
        // instruction, then XML whitespace, then the root element.
        // With text trimming off, the whitespace after the prolog
        // is its own event and must be skipped explicitly, or a
        // newline between declaration and root — the ordinary
        // pretty-printed shape — reads as no root at all. A
        // processing instruction whose target starts with `xml`
        // (any case) is not a prolog: `<?xmlfoo?>` is refused. The
        // exact `xml-stylesheet` target is the standard exception
        // and is accepted like any other instruction.
        match &event {
            Some(Ok((_, _, WalkEvent::Event(Event::Decl(_))))) => {
                event = walk.next_event();
                while let Some(Ok((
                    start,
                    end,
                    WalkEvent::Event(Event::Text(_) | Event::GeneralRef(_)),
                ))) = &event
                {
                    if !xml_content_blank(&text[*start..*end]) {
                        break;
                    }
                    event = walk.next_event();
                }
            }
            Some(Ok((start, end, WalkEvent::Event(Event::PI(_))))) => {
                if pi_target_reserved(&text[*start..*end]) {
                    return Err(malformed("no root element"));
                }
                event = walk.next_event();
                while let Some(Ok((
                    start,
                    end,
                    WalkEvent::Event(Event::Text(_) | Event::GeneralRef(_)),
                ))) = &event
                {
                    if !xml_content_blank(&text[*start..*end]) {
                        break;
                    }
                    event = walk.next_event();
                }
            }
            _ => {}
        }
        let (root_start, tag_end, root) = match event {
            Some(Ok(found)) => found,
            // The refusal names the construct that failed: an
            // unterminated comment before the root is not an
            // unterminated root tag.
            Some(Err(at)) => return Err(malformed(unterminated_construct_name(&text[at..]))),
            None => return Err(malformed("no root element")),
        };
        let (root_name, self_closing) = match &root {
            WalkEvent::Event(Event::Start(start)) => (start.name().as_ref().to_string(), false),
            WalkEvent::Event(Event::Empty(start)) => (start.name().as_ref().to_string(), true),
            // A tag naming the root but carrying a construct or
            // a bare `<` before its `>` is a bad root tag, not
            // a missing root; an invalid name run is a bad root
            // name. Markup or text before the root is no root
            // element, as the former scanner read it.
            WalkEvent::InvalidTag => {
                let token = name_token_len(&text[root_start + 1..]);
                let name = &text[root_start + 1..root_start + 1 + token];
                return Err(malformed(
                    if is_valid_name(name)
                        && !text[root_start + 1 + token..]
                            .chars()
                            .next()
                            .is_some_and(is_name_continuation)
                    {
                        "bad root tag"
                    } else {
                        "bad root name"
                    },
                ));
            }
            _ => return Err(malformed("no root element")),
        };
        if !is_valid_name(&root_name) {
            return Err(malformed("bad root name"));
        }
        if let WalkEvent::Event(Event::Start(start) | Event::Empty(start)) = &root
            && tag_has_bare_lt(start)
        {
            return Err(malformed("bad root tag"));
        }
        // The root open tag without its closing `>` (and without a
        // trailing `/` for a self-closing root). A self-closing root
        // written `<tag ... />` also leaves a trailing space in the
        // open tag; drop it so attribute edits render cleanly
        // (`<tag ... rev="42"/>`, not `<tag ...  rev="42"/>`).
        let mut root_open = text[root_start..tag_end - 1].to_string();
        if self_closing {
            // The empty-element slash, however spaced (`<tag />`,
            // `<tag / >`, `<tag//>`): drop it and the whitespace
            // around it, so attribute edits render cleanly. A
            // slash inside a quoted value is never the last
            // character here — the quote after it is.
            root_open.truncate(
                root_open
                    .trim_end_matches(|c: char| c.is_whitespace())
                    .len(),
            );
            while root_open.ends_with('/') {
                root_open.pop();
                root_open.truncate(
                    root_open
                        .trim_end_matches(|c: char| c.is_whitespace())
                        .len(),
                );
            }
        }
        // Bounded recovery: a root carrying attribute text no
        // recovered occurrence covers is a hostile shape OBS
        // cannot emit. Refuse the document instead of editing
        // around unseen text.
        if scan_attributes(&root_open)
            .iter()
            .any(|occurrence| occurrence.unrecovered)
        {
            return Err(malformed("unrecovered attribute text"));
        }
        if self_closing {
            return match walk.next_event() {
                None => Ok(XmlDoc {
                    root_open,
                    root_name,
                    children: Vec::new(),
                    self_closing: true,
                }),
                _ => Err(malformed("content after the root element")),
            };
        }
        let mut children: Vec<XmlEntry> = Vec::new();
        loop {
            let (start, end, event) = match walk.next_event() {
                Some(Ok(found)) => found,
                Some(Err(at)) => {
                    return Err(malformed(unterminated_construct_name(&text[at..])));
                }
                None => return Err(malformed("unclosed root element")),
            };
            match event {
                WalkEvent::Event(Event::End(close)) => {
                    if close.name().as_ref() != root_name {
                        return Err(malformed("mismatched close tag"));
                    }
                    return match walk.next_event() {
                        None => Ok(XmlDoc {
                            root_open,
                            root_name,
                            children,
                            self_closing: false,
                        }),
                        _ => Err(malformed("content after the root element")),
                    };
                }
                WalkEvent::Event(Event::Start(child)) => {
                    let name = child.name().as_ref().to_string();
                    if !is_valid_name(&name) || tag_has_bare_lt(&child) {
                        return Err(malformed("bad element name"));
                    }
                    let elem_end = match scan_element_end(&mut walk, &name) {
                        ScanElementEnd::End { end, .. } => end,
                        ScanElementEnd::Declaration => {
                            return Err(malformed("declaration inside the root element"));
                        }
                        ScanElementEnd::UnterminatedConstruct(named, _) => {
                            return Err(malformed(named));
                        }
                        ScanElementEnd::Unterminated => {
                            return Err(malformed("unterminated element"));
                        }
                    };
                    children.push(XmlEntry {
                        name: Some(name),
                        raw: text[start..elem_end].to_string(),
                        text: false,
                    });
                }
                WalkEvent::Event(Event::Empty(child)) => {
                    let name = child.name().as_ref().to_string();
                    if !is_valid_name(&name) || tag_has_bare_lt(&child) {
                        return Err(malformed("bad element name"));
                    }
                    children.push(XmlEntry {
                        name: Some(name),
                        raw: text[start..end].to_string(),
                        text: false,
                    });
                }
                WalkEvent::Event(Event::Text(_) | Event::GeneralRef(_)) | WalkEvent::BareLt => {
                    // Character data, kept verbatim; adjacent text
                    // (an entity reference splits it) is one entry.
                    // A bare `<` that starts no construct is text
                    // the same way, so a title fragment at this
                    // level survives an edit verbatim; the
                    // stray-text gate is where typed readers refuse
                    // it.
                    match children.last_mut() {
                        Some(last) if last.text => last.raw.push_str(&text[start..end]),
                        _ => children.push(XmlEntry {
                            name: None,
                            raw: text[start..end].to_string(),
                            text: true,
                        }),
                    }
                }
                WalkEvent::Event(Event::Decl(_) | Event::DocType(_)) => {
                    // A declaration or DOCTYPE inside the root is
                    // not content an edit can preserve: rendering
                    // it back would produce a document no XML
                    // reader accepts, and a typed rewrite would
                    // drop it silently. Fail closed.
                    return Err(malformed("declaration inside the root element"));
                }
                WalkEvent::Markup => {
                    // Other `<!...>` markup as a direct child is
                    // refused the same way, naming the construct;
                    // nested inside a child element it is opaque
                    // character data the raw span preserves.
                    return Err(malformed("markup inside the root element"));
                }
                WalkEvent::InvalidTag => {
                    // A tag naming the child but carrying a
                    // construct before its `>` is a bad element
                    // tag; an invalid name run is a bad element
                    // name, as for the root.
                    let token = name_token_len(&text[start + 1..]);
                    let name = &text[start + 1..start + 1 + token];
                    return Err(malformed(
                        if is_valid_name(name)
                            && !text[start + 1 + token..]
                                .chars()
                                .next()
                                .is_some_and(is_name_continuation)
                        {
                            "bad element tag"
                        } else {
                            "bad element name"
                        },
                    ));
                }
                WalkEvent::EmptyTag => {
                    return Err(malformed("bad element name"));
                }
                WalkEvent::Event(Event::Comment(_) | Event::PI(_) | Event::CData(_)) => {
                    // Opaque entries, kept verbatim: a comment, a
                    // processing instruction, a CDATA section. They
                    // carry no element name, so the name-based edits
                    // never touch them.
                    children.push(XmlEntry {
                        name: None,
                        raw: text[start..end].to_string(),
                        text: false,
                    });
                }
                WalkEvent::Event(Event::Eof) => return Err(malformed("unclosed root element")),
            }
        }
    }

    /// The value of attribute `name` on the root element, or None
    /// when it is absent.
    pub(crate) fn root_attr(&self, name: &str) -> Option<String> {
        find_attr(&self.root_open, name)
    }

    /// The root element name, e.g. `project`.
    pub(crate) fn root_name(&self) -> &str {
        &self.root_name
    }

    /// Set attribute `name` on the root element to `value`, replacing
    /// it when it is already there. The value is replaced in place,
    /// keeping the attribute's position and quoting. Malformed
    /// occurrences of the same name are removed first, so the edit
    /// never appends a further occurrence beside a malformed one
    /// (`name= name='good'` sets the recovered occurrence, leaving
    /// one attribute); malformed occurrences of other names are
    /// preserved verbatim.
    pub(crate) fn set_root_attr(&mut self, name: &str, value: &str) {
        // Fail closed on unrecovered attribute text: parse
        // refuses such a root, and an edit that produced one
        // must not compound it by appending a duplicate beside
        // unseen text.
        if scan_attributes(&self.root_open)
            .iter()
            .any(|occurrence| occurrence.unrecovered)
        {
            return;
        }
        let escaped = xml_escape(value);
        self.remove_malformed_root_attr(name);
        if let Some((start, end)) = scan_attributes(&self.root_open)
            .into_iter()
            .find(|occurrence| occurrence.name == name && occurrence.value.is_some())
            .and_then(|occurrence| occurrence.value)
        {
            self.root_open.replace_range(start..end, &escaped);
            return;
        }
        // Absent: append it to the root open tag.
        self.root_open.push(' ');
        self.root_open.push_str(name);
        self.root_open.push_str("=\"");
        self.root_open.push_str(&escaped);
        self.root_open.push('"');
    }

    /// Remove every malformed occurrence of attribute `name` from
    /// the root open tag. The occurrence name must match exactly,
    /// so a longer malformed attribute ending in the name
    /// (`xrev=` when removing `rev`) is never partially deleted.
    fn remove_malformed_root_attr(&mut self, name: &str) {
        let spans: Vec<(usize, usize)> = scan_attributes(&self.root_open)
            .into_iter()
            .filter(|occurrence| occurrence.name == name && occurrence.value.is_none())
            .map(|occurrence| occurrence.span)
            .collect();
        remove_attr_spans(&mut self.root_open, spans);
    }

    /// The raw text of the first child element named `name`, or None
    /// when there is no such child. Text, comments, and processing
    /// instructions are never elements, so they are never returned.
    pub(crate) fn child(&self, name: &str) -> Option<String> {
        self.children
            .iter()
            .find(|child| child.name.as_deref() == Some(name))
            .map(|child| child.raw.clone())
    }

    /// The raw text of every child element named `name`, in
    /// document order. Opaque entries are never elements, so
    /// they are never returned.
    pub(crate) fn children_named(&self, name: &str) -> Vec<String> {
        self.children
            .iter()
            .filter(|child| child.name.as_deref() == Some(name))
            .map(|child| child.raw.clone())
            .collect()
    }

    /// Replace every child element named `name` with `xml`
    /// (each a single element with that name), at the first
    /// matching child's position, or append them when there
    /// is no such element. An empty `xml` removes the
    /// elements. Anything that is not a single `<name>`
    /// element is an error, so a bad replacement can never
    /// be rendered.
    pub(crate) fn replace_elements(
        &mut self,
        name: &str,
        xml: &[String],
    ) -> Result<(), GeectlError> {
        let mut replacements: Vec<XmlEntry> = Vec::new();
        for fragment in xml {
            let fragment = fragment_element(fragment);
            if fragment.starts_with("<?") {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("not a single <{name}> element: {fragment:?}"),
                ));
            }
            let parsed = XmlDoc::parse(fragment).map_err(|_| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("not a single <{name}> element: {fragment:?}"),
                )
            })?;
            if parsed.root_name != name {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("not a single <{name}> element: {fragment:?}"),
                ));
            }
            replacements.push(XmlEntry {
                name: Some(name.to_string()),
                raw: fragment.to_string(),
                text: false,
            });
        }
        match self
            .children
            .iter()
            .position(|child| child.name.as_deref() == Some(name))
        {
            Some(idx) => {
                self.children
                    .retain(|child| child.name.as_deref() != Some(name));
                for (offset, replacement) in replacements.into_iter().enumerate() {
                    self.children.insert(idx + offset, replacement);
                }
            }
            None => self.children.extend(replacements),
        }
        if self.has_elements() {
            self.self_closing = false;
        }
        Ok(())
    }

    /// The names of the direct child elements, in document order.
    /// Opaque entries (comments, processing instructions, text)
    /// carry no name and are skipped.
    pub(crate) fn child_names(&self) -> Vec<&str> {
        self.children
            .iter()
            .filter_map(|child| child.name.as_deref())
            .collect()
    }

    /// Drop the first child element named one of `names` and
    /// everything after it. True when anything was dropped; false
    /// when no child carries one of the names. Entries before the
    /// first match survive untouched, including the text between them.
    pub(crate) fn truncate_at_element(&mut self, names: &[&str]) -> bool {
        let Some(at) = self.children.iter().position(|child| {
            child
                .name
                .as_deref()
                .is_some_and(|name| names.contains(&name))
        }) else {
            return false;
        };
        self.children.truncate(at);
        true
    }

    /// True when any child is an element (as opposed to text, a
    /// comment, or a processing instruction).
    pub(crate) fn has_elements(&self) -> bool {
        self.children.iter().any(|child| child.name.is_some())
    }

    /// True when any child is not whitespace-only text: an element, a
    /// comment, a processing instruction, or text with content.
    /// Callers use this to decide whether an emptied section is
    /// really empty: whitespace-only children carry no content to
    /// preserve.
    pub(crate) fn has_content(&self) -> bool {
        // Element-content whitespace only: NBSP between children
        // is character data, not formatting (see xml_content_blank).
        self.children
            .iter()
            .any(|child| child.name.is_some() || !xml_content_blank(&child.raw))
    }

    /// Remove attribute `name` from the root element, when it is
    /// there: every occurrence, well-formed and malformed alike,
    /// so no dangling `name=` survives the removal. The whitespace
    /// before each occurrence goes with it, so the tag stays
    /// well-formed. The name must match exactly — a longer
    /// attribute ending in the name is untouched.
    pub(crate) fn remove_root_attr(&mut self, name: &str) {
        // Fail closed on unrecovered attribute text, as in
        // `set_root_attr`: removing a neighbor must not promote
        // or delete around unseen text.
        if scan_attributes(&self.root_open)
            .iter()
            .any(|occurrence| occurrence.unrecovered)
        {
            return;
        }
        let spans: Vec<(usize, usize)> = scan_attributes(&self.root_open)
            .into_iter()
            .filter(|occurrence| occurrence.name == name)
            .map(|occurrence| occurrence.span)
            .collect();
        remove_attr_spans(&mut self.root_open, spans);
    }

    /// Remove every child element named `name`. Opaque entries
    /// (comments, text) are never elements, so they survive.
    pub(crate) fn remove_elements(&mut self, name: &str) {
        self.children
            .retain(|child| child.name.as_deref() != Some(name));
    }

    /// True when a child element named `name` carries attribute `attr`
    /// with value `value`. Opaque entries are never elements, so they
    /// never match.
    pub(crate) fn has_element_with_attr(&self, name: &str, attr: &str, value: &str) -> bool {
        self.children.iter().any(|child| {
            child.name.as_deref() == Some(name)
                && child_open_tag_attr(&child.raw, attr).as_deref() == Some(value)
        })
    }

    /// Remove the child elements named `name` whose attribute `attr`
    /// equals `value`. True when anything was removed. Other elements
    /// with the same name survive, as do opaque entries.
    pub(crate) fn remove_elements_with_attr(
        &mut self,
        name: &str,
        attr: &str,
        value: &str,
    ) -> bool {
        let before = self.children.len();
        self.children.retain(|child| {
            !(child.name.as_deref() == Some(name)
                && child_open_tag_attr(&child.raw, attr).as_deref() == Some(value))
        });
        self.children.len() != before
    }

    /// Append `xml` as a new child element, after the existing
    /// children. `xml` must be a single element; anything else is an
    /// error, so a bad fragment can never be rendered. A self-closing
    /// root gains children, so it stops being self-closing.
    pub(crate) fn append_element(&mut self, xml: &str) -> Result<(), GeectlError> {
        // A prolog-prefixed fragment would embed the prolog
        // mid-document: `parse` skips it, but the raw string is what
        // gets appended. Reject it here instead.
        let fragment = fragment_element(xml);
        if fragment.starts_with("<?") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("not a single element: {xml:?}"),
            ));
        }
        // Only the validation and the name matter: the raw fragment
        // is appended, so the document keeps its own formatting.
        let parsed = XmlDoc::parse(fragment).map_err(|_| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("not a single element: {xml:?}"),
            )
        })?;
        self.children.push(XmlEntry {
            name: Some(parsed.root_name),
            raw: fragment.to_string(),
            text: false,
        });
        self.self_closing = false;
        Ok(())
    }

    /// Replace the child element named `name` with `xml`, or append
    /// `xml` when there is no such element. `xml` must be a single
    /// element with that name; anything else is an error, so a bad
    /// replacement can never be rendered. The replacement takes the
    /// place of the first matching child, so the document order is
    /// preserved; any further duplicates are dropped. The old
    /// remove-then-push moved the element to the end, which reordered
    /// the document and caused a spurious extra PUT on the next
    /// no-change comparison.
    pub(crate) fn replace_or_insert_element(
        &mut self,
        name: &str,
        xml: &str,
    ) -> Result<(), GeectlError> {
        // A prolog-prefixed fragment would embed the prolog
        // mid-document: `parse` skips it, but the raw string is what
        // gets stored. Reject it here instead — the same guard as
        // `append_element`.
        let fragment = fragment_element(xml);
        if fragment.starts_with("<?") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("not a single <{name}> element: {xml:?}"),
            ));
        }
        let parsed = XmlDoc::parse(fragment).map_err(|_| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("not a single <{name}> element: {xml:?}"),
            )
        })?;
        if parsed.root_name != name {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("not a single <{name}> element: {xml:?}"),
            ));
        }
        let replacement = XmlEntry {
            name: Some(name.to_string()),
            raw: fragment.to_string(),
            text: false,
        };
        match self
            .children
            .iter()
            .position(|child| child.name.as_deref() == Some(name))
        {
            Some(idx) => {
                self.children[idx] = replacement;
                // Drop any further duplicates, keeping the replaced
                // element at its original position.
                let mut i = idx + 1;
                while i < self.children.len() {
                    if self.children[i].name.as_deref() == Some(name) {
                        self.children.remove(i);
                    } else {
                        i += 1;
                    }
                }
            }
            None => self.children.push(replacement),
        }
        self.self_closing = false;
        Ok(())
    }

    /// Render the document back to XML.
    pub(crate) fn render(&self) -> String {
        if self.self_closing && self.children.is_empty() {
            return format!("{}/>", self.root_open);
        }
        let mut out = String::new();
        out.push_str(&self.root_open);
        out.push('>');
        for child in &self.children {
            out.push_str(&child.raw);
        }
        out.push_str("</");
        out.push_str(&self.root_name);
        out.push('>');
        out
    }
}

/// The value of attribute `attr` on the open tag of the child element
/// `entry`, or None when the attribute is absent. The open tag ends
/// at the first `>` outside a quoted value, so a `>` inside a value
/// cannot end it early.
fn child_open_tag_attr(entry: &str, attr: &str) -> Option<String> {
    let (end, _) = scan_tag(entry, 0)?;
    find_attr(&entry[..end], attr)
}

/// The index of the first `>` in `s` that is not inside a quoted
/// attribute value, if any. A `>` inside a value (e.g. in a `details`
/// attribute) does not end the tag; scanning for it naively would
/// truncate the tag and drop the attributes after it. `s` is the
/// text after a tag name, or a whole tag's text. None when a bare
/// `<` comes before the tag's `>`: that `>` belongs to a later
/// construct, and reading it as this tag's end would hand the
/// caller a tag text spanning both.
pub(crate) fn find_tag_end(s: &str) -> Option<usize> {
    // Scan the borrowed input directly: copying the remaining
    // tail into a candidate tag per call made a collection loop
    // over small elements quadratic in bytes copied. The three
    // forms callers pass are judged as the tag they belong to —
    // a whole tag (`<service ...>`, `</service>`), a name plus
    // attributes (`service ...`), and attribute text after the
    // name (` name="x">`) — with the shared quote rule deciding
    // which `>` ends the tag and a bare `<` before it refusing.
    let mut tracker = QuoteTracker::new();
    // A separator that is whitespace but not XML whitespace
    // (a form feed, a no-break space) makes the tag malformed,
    // as `scan_tag` judges it — unless the tag is the
    // empty-element form, whose spaced slash the walk recovers.
    let mut needs_empty_slash = false;
    if let Some(rest) = s.strip_prefix('<') {
        // A whole tag: the name (after a close tag's `/`) must be
        // valid and end at a separator, exactly as `scan_tag`
        // judges it; markup, a PI, and an empty or invalid tag
        // have no tag end to read here.
        let name_at = usize::from(rest.starts_with('/'));
        let name_len = name_token_len(&rest[name_at..]);
        let name = &rest[name_at..name_at + name_len];
        if !is_valid_name(name)
            || rest[name_at + name_len..]
                .chars()
                .next()
                .is_some_and(is_name_continuation)
        {
            return None;
        }
        match rest[name_at + name_len..].chars().next() {
            Some(c) if matches!(c, ' ' | '\t' | '\r' | '\n') || c == '/' || c == '>' => {}
            Some(c) if c.is_whitespace() => needs_empty_slash = true,
            _ => return None,
        }
    } else if s.starts_with(|c: char| c.is_whitespace() || c == '/' || c == '>') {
        needs_empty_slash = s
            .chars()
            .next()
            .is_some_and(|c| c.is_whitespace() && !matches!(c, ' ' | '\t' | '\r' | '\n'));
        // Attribute text after the name: judge it as the tail of
        // a tag whose name was already read, so the quote rule
        // sees the same preceding token it would in the whole
        // tag (a quote after a slash abutting the name opens
        // nothing).
        tracker.feed('<');
        tracker.feed('x');
    } else {
        // A name plus attributes: the same valid-name rule.
        let name_len = name_token_len(s);
        if !is_valid_name(&s[..name_len])
            || s[name_len..]
                .chars()
                .next()
                .is_some_and(is_name_continuation)
        {
            return None;
        }
        match s[name_len..].chars().next() {
            Some(c) if matches!(c, ' ' | '\t' | '\r' | '\n') || c == '/' || c == '>' => {}
            Some(c) if c.is_whitespace() => needs_empty_slash = true,
            _ => return None,
        }
        tracker.feed('<');
    }
    // The last unquoted, non-whitespace character: the
    // empty-element slash when the boundary needs one.
    let mut last: Option<char> = None;
    for (at, c) in s.char_indices() {
        if !tracker.in_quote() {
            match c {
                '>' => {
                    return (!needs_empty_slash || last == Some('/')).then_some(at);
                }
                // The leading `<` of a whole tag is the tag's
                // own; any later bare `<` means the `>` ahead
                // belongs to a later construct.
                '<' if at > 0 => return None,
                _ => {}
            }
            if !c.is_whitespace() {
                last = Some(c);
            }
        }
        tracker.feed(c);
    }
    None
}

/// Skip a leading XML prolog (`<?xml ...?>`) in `body`, if present.
/// The input is expected to be already trimmed: a prolog is only
/// recognised at the very start (a BOM before it is part of the
/// prolog shape and is stripped with it), and anything after it is
/// trimmed of leading whitespace. Without a prolog the input is
/// returned unchanged apart from a leading BOM. The prolog must
/// terminate (`?>`) — an unterminated
/// prolog is an error, not a missing document — and `<?xmlfoo` is not
/// a prolog at all, so it is an error too.
pub(crate) fn skip_xml_prolog(body: &str) -> Result<&str, ()> {
    // A BOM before the declaration is part of the prolog shape,
    // not content: the walk strips it, and the returned slice
    // starts after the declaration either way.
    let body = body.trim_start_matches('\u{feff}');
    let Some(after) = body.strip_prefix("<?xml") else {
        return Ok(body);
    };
    let first = after.chars().next();
    if !matches!(first, Some(c) if matches!(c, ' ' | '\t' | '\r' | '\n') || c == '?') {
        return Err(());
    }
    let mut walk = EventWalk::new(body);
    match walk.next_event() {
        Some(Ok((_, end, WalkEvent::Event(Event::Decl(_))))) =>
        // Only XML whitespace is formatting after the prolog: NBSP
        // there is junk the strict parser refuses, not whitespace
        // to drop silently.
        {
            Ok(body[end..].trim_start_matches([' ', '\t', '\r', '\n']))
        }
        _ => Err(()),
    }
}

/// Each occurrence of element `name` in `body`, as its full text
/// including the tags. The tag name must end at whitespace, `/`, or
/// `>` (so `<resultlist>` never matches a search for `<result`). The
/// search reads through the shared child walk, so an element hidden
/// in a comment or a CDATA section is never found, and nested
/// elements of the same name read as one whole element. Markup
/// (`<!FOO bar>`) is skipped whole and the search continues after
/// it, so an element following markup is found, never silently
/// dropped. An unterminated element is a server error: the scan
/// fails instead of returning the partial list, so a truncated
/// document never reads as a smaller matrix. An unterminated
/// comment, CDATA section, or instruction is opaque to the end of
/// the input — what it hides is inside it, not after it — so the
/// elements before it are the complete list.
pub(crate) fn xml_elements<'a>(body: &'a str, name: &str) -> Result<Vec<&'a str>, GeectlError> {
    let spans = xml_descendant_spans(body, name).map_err(|err| match err {
        XmlScanError::Unterminated { .. } => GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS response: unterminated <{name}> element"),
        ),
        XmlScanError::EmptyName { .. } => GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS response: empty tag name in element content",
        ),
        XmlScanError::InvalidName { .. } => GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS response: invalid tag name in element content",
        ),
    })?;
    // A duplicate or malformed attribute on a row refuses:
    // the row's values are read from its open tag, and
    // first-wins there fabricates the row.
    if spans.iter().any(|&(start, tag_end, _, _, _)| {
        xml_tag_has_duplicate_or_malformed_attr(&body[start + 1 + name.len()..tag_end - 1])
    }) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected OBS response: duplicate or malformed attribute on <{name}> element"
            ),
        ));
    }
    Ok(spans
        .iter()
        .map(|&(start, _, _, elem_end, _)| &body[start..elem_end])
        .collect())
}

/// The element starting at `start` (the `<` of its opening tag)
/// as `(close_start, end)`: where its own close tag starts and
/// the index just past it, honouring nesting of the same element
/// name. The shared walk reads through comments and CDATA, so a
/// close tag inside a comment or a CDATA section, or a nested
/// element of the same name, does not end the element early —
/// the boundary a naive search for the close text gets wrong.
/// None when the element is unterminated, and None when `start`
/// is not at that element's opening tag — a comment, a CDATA
/// section, markup, or a bare `<` there is a refusal, not a scan
/// to a later close tag. The opening tag must not be
/// self-closing: the caller checks that first.
pub(crate) fn xml_element_span(inner: &str, start: usize, name: &str) -> Option<(usize, usize)> {
    let mut walk = EventWalk::from_offset(inner, start);
    let (_, _, event) = match walk.next_event()? {
        Ok(found) => found,
        Err(_) => return None,
    };
    match event {
        WalkEvent::Event(Event::Start(open)) if open.name().as_ref() == name => {
            match scan_element_end(&mut walk, name) {
                ScanElementEnd::End { close_start, end } => Some((close_start, end)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// True when `span` (a tag's raw text, or an unscannable tail)
/// carries `marker` outside a quoted section. A comment or
/// instruction inside a tag (`<arch <!-- x --> >`) is not an event
/// of its own — the library scans the whole tag as one — but it is
/// still content a typed rewrite drops, so the tag span itself is
/// judged, quote-aware: inside a quoted section the marker is
/// quoted text, and garbage before it (`"a="junk <!-- x -->`)
/// hides it no more than it hides the construct itself.
fn span_has_marker(span: &str, marker: &str) -> bool {
    let mut tracker = QuoteTracker::new();
    for (at, c) in span.char_indices() {
        if !tracker.in_quote() && span[at..].starts_with(marker) {
            return true;
        }
        tracker.feed(c);
    }
    false
}

/// True when `text` carries a comment (`marker` is `<!--`) or a
/// processing instruction (`marker` is `<?`) as markup, at any
/// depth: inside a quoted attribute value or a CDATA section the
/// marker is literal text, a quote in element text does not hide a
/// later comment, and a marker inside a tag itself counts — it is
/// content the typed model carries nowhere.
pub(crate) fn xml_has_markup(text: &str, marker: &str) -> bool {
    let mut walk = EventWalk::new(text);
    loop {
        match walk.next_event() {
            None => return false,
            Some(Ok((_, _, WalkEvent::Event(Event::Comment(_))))) if marker == "<!--" => {
                return true;
            }
            Some(Ok((_, _, WalkEvent::Event(Event::PI(_) | Event::Decl(_))))) if marker == "<?" => {
                return true;
            }
            // A marker inside a tag, or inside a DOCTYPE internal
            // subset, is not an event of its own; the span itself
            // is judged, quote-aware.
            Some(Ok((
                start,
                end,
                WalkEvent::Event(
                    Event::Start(_)
                    | Event::Empty(_)
                    | Event::End(_)
                    | Event::DocType(_)
                    | Event::Decl(_),
                )
                | WalkEvent::Markup,
            ))) => {
                if span_has_marker(&text[start..end], marker) {
                    return true;
                }
            }
            Some(Ok(_)) => {}
            // An unterminated comment or instruction is still the
            // markup the caller refuses to drop, including one
            // inside a tag that never closes.
            Some(Err(at)) => return span_has_marker(&text[at..], marker),
        }
    }
}

/// Why the child walk could not scan the construct at a `<`: the
/// construct never terminates, or the tag name is empty or invalid.
/// `child` names the element whose end was missing, when the scan
/// got that far.
pub(crate) enum XmlScanError<'a> {
    Unterminated {
        at: usize,
        child: Option<&'a str>,
        /// The unterminated construct inside the child, named
        /// with its offset, when the scan got that far.
        construct: Option<(&'static str, usize)>,
    },
    EmptyName {
        at: usize,
    },
    InvalidName {
        at: usize,
    },
}

/// One direct child of element content, as the shared child walk
/// scans it: the text between constructs, or one construct starting
/// at a `<`. The collect path, the reject path, and the descendant
/// extraction all read through this walk, so the CDATA-aware
/// scanning has a single implementation: a comment or CDATA section
/// is one item here, never a place a `<name` search can mistake for
/// an element.
pub(crate) enum XmlChild<'a> {
    /// Character data between constructs, with its byte offset in
    /// the scanned content. An entity reference is its own text
    /// item, as its raw `&name;` source.
    Text { start: usize, text: &'a str },
    /// A comment, as its full text including `<!--` and `-->`.
    Comment { start: usize, text: &'a str },
    /// A processing instruction, as its full text including `<?`
    /// and `?>`.
    Pi { start: usize, text: &'a str },
    /// A CDATA section, with its byte offset in the scanned
    /// content. Its text is never read: every policy rejects a
    /// CDATA section where it appears, or skips it as opaque.
    Cdata { start: usize },
    /// Other markup (`<!...>` that is neither a comment, a CDATA
    /// section, nor a DOCTYPE), as its full text. The searches
    /// skip it and keep scanning; the stray-text gate rejects only
    /// a modeled tag hidden inside it.
    Markup { start: usize, text: &'a str },
    /// A declaration or DOCTYPE in element content, with its byte
    /// offset: markup the typed model carries nowhere, refused by
    /// the gate where other markup is only checked for a hidden
    /// modeled tag.
    Declaration { start: usize },
    /// A closing tag at this level, with its byte offset in the
    /// scanned content.
    CloseTag { start: usize },
    /// A child element: its tag name, its byte offset, the offset
    /// just past its opening tag, where its close tag starts
    /// (`elem_end` for a self-closing element, which has none),
    /// the offset just past the whole element, and whether the
    /// opening tag is self-closing.
    Element {
        start: usize,
        name: &'a str,
        tag_end: usize,
        close_start: usize,
        elem_end: usize,
        self_closing: bool,
    },
}

/// The element name of the construct at `at` (its `<`), when it
/// carries a valid one. An unterminated tag still names its
/// element, so a search for that element fails instead of reading a
/// truncated document as a smaller list.
fn construct_name(inner: &str, at: usize) -> Option<&str> {
    let after_lt = inner.get(at + 1..)?;
    let name_len = name_token_len(after_lt);
    let name = &after_lt[..name_len];
    // A non-ASCII continuation makes a longer, invalid name:
    // the construct names no element this layer reads, never
    // the ASCII prefix.
    let longer = after_lt[name_len..]
        .chars()
        .next()
        .is_some_and(is_name_continuation);
    (is_valid_name(name) && !longer).then_some(name)
}

/// The shared child walk over element content: each direct child in
/// document order. Malformed content is yielded once as the scan
/// fact (what failed, at which offset), and the walk then resumes
/// past the `<` that failed: a caller that treats the fact as fatal
/// ends there, while the descendant search skips past content that
/// is not the element it looks for. Each policy renders the fact in
/// its own terms.
pub(crate) struct XmlChildren<'a> {
    inner: &'a str,
    walk: EventWalk<'a>,
}

impl<'a> XmlChildren<'a> {
    /// Walk the direct children of `inner`, the content between an
    /// element's open and close tags.
    pub(crate) fn new(inner: &'a str) -> Self {
        XmlChildren {
            inner,
            walk: EventWalk::new(inner),
        }
    }
}

impl<'a> Iterator for XmlChildren<'a> {
    type Item = Result<XmlChild<'a>, XmlScanError<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let (start, end, event) = match self.walk.next_event()? {
            Ok(found) => found,
            Err(at) => {
                // Report the fact once, then resume past the `<`
                // that failed, so a caller that skips the fact can
                // never loop.
                self.walk.resume_at(at + 1);
                return Some(Err(XmlScanError::Unterminated {
                    at,
                    child: construct_name(self.inner, at),
                    construct: match unterminated_construct_name(&self.inner[at..]) {
                        "unterminated element" => None,
                        named => Some((named, at)),
                    },
                }));
            }
        };
        let inner = self.inner;
        // A bare `<` is character data; an invalid or empty tag
        // is the scan fact, yielded once — the walk has already
        // resumed past it, so a caller that skips the fact still
        // finds the element after it.
        let event = match event {
            WalkEvent::BareLt => {
                return Some(Ok(XmlChild::Text {
                    start,
                    text: &inner[start..end],
                }));
            }
            WalkEvent::InvalidTag => {
                return Some(Err(XmlScanError::InvalidName { at: start }));
            }
            WalkEvent::EmptyTag => {
                return Some(Err(XmlScanError::EmptyName { at: start }));
            }
            WalkEvent::Markup => {
                return Some(Ok(XmlChild::Markup {
                    start,
                    text: &inner[start..end],
                }));
            }
            WalkEvent::Event(event) => event,
        };
        Some(Ok(match event {
            Event::Text(_) | Event::GeneralRef(_) => XmlChild::Text {
                start,
                text: &inner[start..end],
            },
            Event::Comment(_) => XmlChild::Comment {
                start,
                text: &inner[start..end],
            },
            Event::PI(_) => XmlChild::Pi {
                start,
                text: &inner[start..end],
            },
            Event::CData(_) => XmlChild::Cdata { start },
            // A declaration or DOCTYPE in element content is
            // markup the typed model carries nowhere, not a
            // processing instruction to skip.
            Event::Decl(_) | Event::DocType(_) => XmlChild::Declaration { start },
            Event::End(_) => XmlChild::CloseTag { start },
            Event::Empty(open) => {
                let qname = open.name();
                let name = qname.as_ref();
                if name.is_empty() {
                    self.walk.resume_at(start + 1);
                    return Some(Err(XmlScanError::EmptyName { at: start }));
                }
                if !is_valid_name(name) || tag_has_bare_lt(&open) {
                    self.walk.resume_at(start + 1);
                    return Some(Err(XmlScanError::InvalidName { at: start }));
                }
                // The name borrows from the input, not the event:
                // it starts just past the `<`.
                XmlChild::Element {
                    start,
                    name: &inner[start + 1..start + 1 + name.len()],
                    tag_end: end,
                    close_start: end,
                    elem_end: end,
                    self_closing: true,
                }
            }
            Event::Start(open) => {
                let qname = open.name();
                let name = qname.as_ref();
                if name.is_empty() {
                    self.walk.resume_at(start + 1);
                    return Some(Err(XmlScanError::EmptyName { at: start }));
                }
                if !is_valid_name(name) || tag_has_bare_lt(&open) {
                    self.walk.resume_at(start + 1);
                    return Some(Err(XmlScanError::InvalidName { at: start }));
                }
                let name = &inner[start + 1..start + 1 + name.len()];
                match scan_element_end(&mut self.walk, name) {
                    ScanElementEnd::End {
                        close_start,
                        end: elem_end,
                    } => XmlChild::Element {
                        start,
                        name,
                        tag_end: end,
                        close_start,
                        elem_end,
                        self_closing: false,
                    },
                    ScanElementEnd::UnterminatedConstruct(named, at) => {
                        self.walk.resume_at(start + 1);
                        return Some(Err(XmlScanError::Unterminated {
                            at: start,
                            child: Some(name),
                            construct: Some((named, at)),
                        }));
                    }
                    _ => {
                        self.walk.resume_at(start + 1);
                        return Some(Err(XmlScanError::Unterminated {
                            at: start,
                            child: Some(name),
                            construct: None,
                        }));
                    }
                }
            }
            Event::Eof => return None,
        }))
    }
}

/// The descendant elements named `name` in `inner`, each as its byte
/// offset, the offset just past its opening tag, where its close tag
/// starts (the element end for a self-closing element), the offset
/// just past the whole element, and whether the opening tag is
/// self-closing.
/// A match is never descended into; any other element is, so a match
/// hidden in a comment or a CDATA section is never found and a match
/// nested in another element is. Malformed content that is not the
/// searched element is skipped — the failed `<` reads as text, as
/// the marker search before it never parsed that content at all —
/// while an unterminated searched element ends the scan with the
/// fact, never a partial list. A bare or invalid construct never
/// swallows the element after it (`<x <b>y</b>` still finds the
/// `<b>`), and mismatched nesting that closes an ancestor while
/// the searched element is open is an unterminated searched
/// element, not a span running past the ancestor's close.
/// One descendant span: `(start, tag_end, close_start, elem_end,
/// self_closing)`, as [`xml_descendant_spans`] documents.
pub(crate) type DescendantSpan = (usize, usize, usize, usize, bool);

pub(crate) fn xml_descendant_spans<'a>(
    inner: &'a str,
    name: &str,
) -> Result<Vec<DescendantSpan>, XmlScanError<'a>> {
    // One event walk with an explicit stack, not recursion and not
    // a rescan per nesting level: a hostile deeply-nested document
    // must not exhaust the call stack or the clock. The stack
    // tracks every open element, so an ancestor close while the
    // searched element is open is judged, and a match is captured
    // whole and never descended into. Each name's nearest open
    // index is linked, so a close tag finds its element in one
    // lookup instead of scanning the stack — mismatched closes in
    // a deeply nested document stay linear. A comment, CDATA
    // section, processing instruction, or markup construct is one
    // opaque step, never a place a match can hide and never the
    // end of the search: an element after markup is found.
    struct Open<'a> {
        name: &'a str,
        /// The match this open element started, when it is the
        /// searched element: its start and open-tag end.
        matched: Option<(usize, usize)>,
        /// The previous open element with the same name.
        prev: Option<usize>,
    }
    let mut out = Vec::new();
    let mut stack: Vec<Open<'a>> = Vec::new();
    let mut top: HashMap<&'a str, usize> = HashMap::new();
    // The stack index of the open match, when one is open: at
    // most one, because a match is never descended into. The
    // unterminated fact carries the match's own offset, where the
    // element that never closed starts.
    let mut matched_at: Option<usize> = None;
    let mut walk = EventWalk::new(inner);
    loop {
        let (start, end, event) = match walk.next_event() {
            None => {
                // An open match at the end of input never closed.
                if let Some(open) = matched_at.map(|at| &stack[at]) {
                    return Err(XmlScanError::Unterminated {
                        at: open.matched.unwrap().0,
                        child: Some(open.name),
                        construct: None,
                    });
                }
                return Ok(out);
            }
            Some(Ok(found)) => found,
            Some(Err(at)) => {
                // An unterminated comment, CDATA section,
                // instruction, or DOCTYPE is opaque to the end of
                // the input: nothing after it is outside it, and
                // resuming inside it would find elements it hides.
                // The elements already found are the complete
                // list, unless the searched element itself is
                // still open across it.
                if inner[at..].starts_with("<!") || inner[at..].starts_with("<?") {
                    if let Some(open) = matched_at.map(|at| &stack[at]) {
                        return Err(XmlScanError::Unterminated {
                            at: open.matched.unwrap().0,
                            child: Some(open.name),
                            construct: None,
                        });
                    }
                    return Ok(out);
                }
                // Malformed content that is not the searched
                // element is skipped past its `<`; the searched
                // element itself, unterminated, is a failure.
                if let Some(found) = construct_name(inner, at).filter(|found| *found == name) {
                    return Err(XmlScanError::Unterminated {
                        at,
                        child: Some(found),
                        construct: None,
                    });
                }
                walk.resume_at(at + 1);
                continue;
            }
        };
        match event {
            WalkEvent::Event(Event::Empty(open)) => {
                let qname = open.name();
                let tag_name = qname.as_ref();
                if !is_valid_name(tag_name) || tag_has_bare_lt(&open) {
                    // A malformed tag naming the searched
                    // element fails the search, as the child
                    // search and the gate refuse it: silently
                    // dropping it would read as a smaller list.
                    // Any other bare or invalid construct is
                    // text: resume past its `<` so it cannot
                    // swallow the element after it.
                    if purported_element(inner, start, name) {
                        return Err(XmlScanError::InvalidName { at: start });
                    }
                    walk.resume_at(start + 1);
                    continue;
                }
                if tag_name == name && matched_at.is_none() {
                    out.push((start, end, end, end, true));
                }
            }
            WalkEvent::Event(Event::Start(open)) => {
                let qname = open.name();
                let tag_name = qname.as_ref();
                if !is_valid_name(tag_name) || tag_has_bare_lt(&open) {
                    if purported_element(inner, start, name) {
                        return Err(XmlScanError::InvalidName { at: start });
                    }
                    walk.resume_at(start + 1);
                    continue;
                }
                let matched = if tag_name == name && matched_at.is_none() {
                    matched_at = Some(stack.len());
                    Some((start, end))
                } else {
                    None
                };
                let element_name = &inner[start + 1..start + 1 + tag_name.len()];
                let prev = top.insert(element_name, stack.len());
                stack.push(Open {
                    name: element_name,
                    matched,
                    prev,
                });
            }
            WalkEvent::Event(Event::End(close)) => {
                let qname = close.name();
                let close_name = qname.as_ref();
                if let Some(&at) = top.get(close_name) {
                    if matched_at.is_some_and(|matched| matched > at) {
                        // An ancestor above the searched element
                        // closes while it is still open: mismatched
                        // nesting, not a whole element. The searched
                        // element's own close over an unclosed inner
                        // element stays lenient, as the OBS response
                        // fixtures pin (`<download><archfilter>x
                        // </download>`).
                        let open = &stack[matched_at.unwrap()];
                        return Err(XmlScanError::Unterminated {
                            at: open.matched.unwrap().0,
                            child: Some(open.name),
                            construct: None,
                        });
                    }
                    let mut closed_match = None;
                    while stack.len() > at {
                        let drained = stack.pop().unwrap();
                        match drained.prev {
                            Some(previous) => {
                                top.insert(drained.name, previous);
                            }
                            None => {
                                top.remove(drained.name);
                            }
                        }
                        if drained.matched.is_some() {
                            closed_match = drained.matched;
                        }
                    }
                    if let Some((match_start, tag_end)) = closed_match {
                        matched_at = None;
                        out.push((match_start, tag_end, start, end, false));
                    }
                }
                // A close tag matching nothing open is ignored, as
                // the former scanner ignored it.
            }
            // A tag naming the searched element but carrying
            // a construct, an element, or a close tag before
            // its `>` (`<title <!-- c --> >`,
            // `<b <c>x</c> >y</b>`) fails the search instead
            // of silently dropping the element, at any depth:
            // nested inside an open match it would otherwise
            // truncate the match at the next close tag, and
            // after a complete element it would return a
            // partial list. An invalid tag naming some other
            // element is skipped past its `<`, so the element
            // interrupting it is still found.
            WalkEvent::InvalidTag if purported_element(inner, start, name) => {
                return Err(XmlScanError::InvalidName { at: start });
            }
            // Markup, a bare fragment, and an empty tag are
            // skipped: the walk has resumed past them, so the
            // element after one is still found. One rule for
            // every malformed shape — none of them ends the
            // search with a silently partial list.
            _ => {}
        }
    }
}

/// The direct child elements named `name` in `inner` (the content
/// between an element's open and close tags), as their full text
/// including the tags. Unlike [`xml_elements`], this does not descend:
/// a `<package>` inside a `<cycle>` is a grandchild, not a child, and
/// is skipped. Markup (`<!FOO bar>`) and a declaration are skipped
/// whole and the search continues after them, as in
/// [`xml_elements`]. A malformed remainder — an unterminated child,
/// comment, or processing instruction, a missing tag end, an
/// empty or invalid tag name, a missing element end, or a stray
/// closing tag at this level — is a server error, never a partial
/// list: like [`xml_elements`], the caller treats the missing
/// content as malformed.
pub(crate) fn xml_child_elements<'a>(
    inner: &'a str,
    name: &str,
) -> Result<Vec<&'a str>, GeectlError> {
    let unterminated = || {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS response: unterminated <{name}> element"),
        )
    };
    let stray_close = || {
        GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS response: stray closing tag in element content",
        )
    };
    let mut out = Vec::new();
    for child in XmlChildren::new(inner) {
        match child {
            Ok(XmlChild::Element {
                start,
                name: tag_name,
                elem_end,
                ..
            }) if tag_name == name => out.push(&inner[start..elem_end]),
            Ok(XmlChild::CloseTag { .. }) => return Err(stray_close()),
            Ok(_) => {}
            Err(XmlScanError::Unterminated { .. }) => return Err(unterminated()),
            Err(XmlScanError::EmptyName { .. }) => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS response: empty tag name in element content",
                ));
            }
            Err(XmlScanError::InvalidName { .. }) => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS response: invalid tag name in element content",
                ));
            }
        }
    }
    Ok(out)
}

/// Reject stray text and CDATA sections in `inner`, the content
/// between an element's open and close tags. The typed model carries
/// no text for the element, so dropped content would otherwise read
/// as valid while the parse silently loses it — hence fail closed.
/// A `-->` overlapping the comment opener (`<!-->`, `<!--->`) is an
/// unterminated comment, not a closed one. A section inside a modeled
/// text child is rejected: the readers decode entities only, so it
/// would read as the literal wrapper in the field value. Any markup
/// inside such a child is rejected for the same reason, and text
/// inside an attribute-only child is rejected too: the readers take
/// its attributes only, so the text would vanish. A modeled
/// tag hidden in skipped content is rejected as well: the descendant
/// readers search raw text and would still find it there. A
/// declaration or DOCTYPE is rejected as markup; other `<!...>`
/// markup is opaque preserved content, rejected only when a modeled
/// tag hides inside it. Unmodeled
/// children are skipped deliberately, not rejected: real meta carries
/// settings outside the typed model, and the write path preserves
/// them — the gate rejects only content the readers would misread.
/// Errors carry the byte offset of the offending content within
/// `inner`.
/// What a modeled child of a gated element holds: plain text the
/// readers decode, attributes only with no text, or a structured
/// child whose own inner is gated separately.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ModeledChildKind {
    Text,
    AttributeOnly,
    Structured,
}

pub(crate) fn xml_reject_stray_text(
    inner: &str,
    element: &str,
    subject: &str,
) -> Result<(), GeectlError> {
    let stray_text = |at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected {subject}: stray text in <{element}> at offset {at}"),
        )
    };
    let cdata = |at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected {subject}: CDATA section in <{element}> at offset {at}"),
        )
    };
    let markup = |at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected {subject}: markup in <{element}> at offset {at}"),
        )
    };
    let cdata_in_child = |child: &str, at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected {subject}: CDATA section in <{child}> in <{element}> at offset {at}"
            ),
        )
    };
    let text_in_child = |child: &str, at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected {subject}: text in <{child}> in <{element}> at offset {at}"),
        )
    };
    let markup_in_child = |child: &str, at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected {subject}: markup in <{child}> in <{element}> at offset {at}"),
        )
    };
    let hidden_modeled_tag = |tag: &str, at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected {subject}: hidden <{tag}> in <{element}> at offset {at}"),
        )
    };
    // The tags the typed parsers read out of this element, and
    // what each holds. The descendant readers search raw text, so a
    // modeled tag hidden in skipped content would still be found:
    // any occurrence of one in skipped content is rejected, markup
    // or not.
    let modeled_children: &[(&str, ModeledChildKind)] = match element {
        "repository" => &[
            ("arch", ModeledChildKind::Text),
            ("path", ModeledChildKind::AttributeOnly),
            ("download", ModeledChildKind::Structured),
            ("releasetarget", ModeledChildKind::AttributeOnly),
            ("hostsystem", ModeledChildKind::AttributeOnly),
        ],
        "download" => &[
            ("archfilter", ModeledChildKind::Text),
            ("master", ModeledChildKind::AttributeOnly),
            ("pubkey", ModeledChildKind::Text),
        ],
        "project" => &[
            ("repository", ModeledChildKind::Structured),
            ("devel", ModeledChildKind::AttributeOnly),
            ("person", ModeledChildKind::AttributeOnly),
            ("group", ModeledChildKind::AttributeOnly),
            ("title", ModeledChildKind::Text),
            ("description", ModeledChildKind::Text),
            ("url", ModeledChildKind::Text),
            ("scmsync", ModeledChildKind::Text),
            ("maintenance", ModeledChildKind::Structured),
        ],
        "package" => &[
            ("devel", ModeledChildKind::AttributeOnly),
            ("person", ModeledChildKind::AttributeOnly),
            ("group", ModeledChildKind::AttributeOnly),
            ("title", ModeledChildKind::Text),
            ("description", ModeledChildKind::Text),
            ("url", ModeledChildKind::Text),
            ("scmsync", ModeledChildKind::Text),
            ("releasename", ModeledChildKind::Text),
            ("build", ModeledChildKind::Structured),
        ],
        "build" => &[
            ("disable", ModeledChildKind::AttributeOnly),
            ("enable", ModeledChildKind::AttributeOnly),
        ],
        // A <maintains> holds no text: the readers take its
        // project attribute only, so text inside it would vanish —
        // modeled attribute-only like <path> and <devel>.
        "maintenance" => &[("maintains", ModeledChildKind::AttributeOnly)],
        _ => &[],
    };
    // The offset of a modeled tag's open marker in `span`, if one
    // occurs as a tag (not as a longer name like `<archx>`). One
    // pass over the `<`s, judging each name token against the
    // modeled list, instead of a rescan per modeled tag.
    let hidden_tag = |span: &str| -> Option<(&str, usize)> {
        let mut from = 0;
        while let Some(rel) = span[from..].find('<') {
            let at = from + rel;
            let after = &span[at + 1..];
            let token = &after[..name_token_len(after)];
            if let Some(&(tag, _)) = modeled_children.iter().find(|&&(tag, _)| tag == token) {
                let boundary = after[token.len()..].chars().next();
                if boundary.is_none_or(|c| c.is_whitespace() || c == '/' || c == '>') {
                    return Some((tag, at));
                }
            }
            from = at + 1;
        }
        None
    };
    let unterminated = |at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS response: unterminated content in <{element}> at offset {at}"),
        )
    };
    let unterminated_child = |child: &str, at: usize| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected OBS response: unterminated <{child}> in <{element}> at offset {at}"
            ),
        )
    };
    // Stray text starts at the first non-whitespace character, not
    // at the whitespace before it.
    let first_content = |text: &str| {
        text.find(|c: char| !matches!(c, ' ' | '\t' | '\r' | '\n'))
            .unwrap_or(text.len())
    };
    for child in XmlChildren::new(inner) {
        let child = match child {
            Ok(child) => child,
            Err(XmlScanError::Unterminated {
                at,
                child,
                construct,
            }) => {
                return Err(match construct {
                    Some((named, construct_at)) if child.is_some() => GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected OBS response: {named} in <{element}> at offset {construct_at}"
                        ),
                    ),
                    _ => match child {
                        Some(child) => unterminated_child(child, at),
                        None => unterminated(at),
                    },
                });
            }
            Err(XmlScanError::EmptyName { at }) => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS response: empty tag name in <{element}> at offset {at}"
                    ),
                ));
            }
            Err(XmlScanError::InvalidName { at }) => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS response: invalid tag name in <{element}> at offset {at}"
                    ),
                ));
            }
        };
        match child {
            XmlChild::Text { start, text } => {
                if !xml_content_blank(text) {
                    return Err(stray_text(start + first_content(text)));
                }
            }
            XmlChild::Cdata { start, .. } => return Err(cdata(start)),
            // A declaration or DOCTYPE is refused outright: the
            // typed model carries it nowhere and a rewrite would
            // drop it silently. Other markup is opaque content
            // the write path preserves, checked only for a modeled
            // tag hidden inside it, like a comment.
            XmlChild::Declaration { start } => return Err(markup(start)),
            XmlChild::Markup { start, text }
            | XmlChild::Comment { start, text }
            | XmlChild::Pi { start, text } => {
                if let Some((tag, rel)) = hidden_tag(text) {
                    return Err(hidden_modeled_tag(tag, start + rel));
                }
            }
            XmlChild::CloseTag { start, .. } => {
                // The parent's close was stripped by the caller, so nothing may close here.
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected {subject}: stray closing tag in <{element}> at offset {start}"
                    ),
                ));
            }
            XmlChild::Element {
                start,
                name: tag_name,
                tag_end,
                close_start,
                elem_end,
                self_closing,
            } => {
                // Every child's tag span is checked past its own tag
                // name, so the name itself is not read as hidden: a
                // modeled tag in an attribute value would still be
                // found by the descendant readers.
                let after_name = start + 1 + tag_name.len();
                if let Some((tag, rel)) = hidden_tag(&inner[after_name..tag_end]) {
                    return Err(hidden_modeled_tag(tag, after_name + rel));
                }
                let kind = modeled_children
                    .iter()
                    .find(|&&(tag, _)| tag == tag_name)
                    .map(|&(_, kind)| kind);
                if self_closing {
                    // Self-closing child: nothing more to check.
                } else if kind == Some(ModeledChildKind::Text) {
                    // A modeled text child holds plain text only: the
                    // readers decode entities only, so any markup
                    // inside it would read as the literal value.
                    let tail = &inner[tag_end..close_start];
                    if let Some(rel) = tail.find('<') {
                        let at = tag_end + rel;
                        if tail[rel..].starts_with("<![CDATA[") {
                            return Err(cdata_in_child(tag_name, at));
                        }
                        return Err(markup_in_child(tag_name, at));
                    }
                } else if kind == Some(ModeledChildKind::AttributeOnly) {
                    // An attribute-only child holds no text: the
                    // readers take its attributes only, so text
                    // inside it would vanish. Its inner span is
                    // walked and any text, CDATA section, or nested
                    // element is rejected; a modeled tag hidden in a
                    // comment or processing instruction is rejected
                    // like anywhere else.
                    let tail = &inner[tag_end..close_start];
                    for inner_child in XmlChildren::new(tail) {
                        match inner_child {
                            Ok(XmlChild::Text { start, text }) => {
                                if !xml_content_blank(text) {
                                    return Err(text_in_child(
                                        tag_name,
                                        tag_end + start + first_content(text),
                                    ));
                                }
                            }
                            Ok(XmlChild::Cdata { start }) => {
                                return Err(cdata_in_child(tag_name, tag_end + start));
                            }
                            Ok(XmlChild::Element { start, .. })
                            | Ok(XmlChild::CloseTag { start }) => {
                                return Err(markup_in_child(tag_name, tag_end + start));
                            }
                            Ok(XmlChild::Declaration { start }) => {
                                return Err(markup_in_child(tag_name, tag_end + start));
                            }
                            Ok(XmlChild::Markup { start, text })
                            | Ok(XmlChild::Comment { start, text })
                            | Ok(XmlChild::Pi { start, text }) => {
                                if let Some((tag, rel)) = hidden_tag(text) {
                                    return Err(hidden_modeled_tag(tag, tag_end + start + rel));
                                }
                            }
                            Err(XmlScanError::Unterminated {
                                at,
                                child,
                                construct,
                            }) => {
                                return Err(match construct {
                                    Some((named, construct_at)) if child.is_some() => {
                                        GeectlError::new(
                                            ErrorKind::ServerError,
                                            format!(
                                                "unexpected OBS response: {named} in <{element}> at offset {}",
                                                tag_end + construct_at
                                            ),
                                        )
                                    }
                                    _ => match child {
                                        Some(child) => unterminated_child(child, tag_end + at),
                                        None => unterminated(tag_end + at),
                                    },
                                });
                            }
                            Err(XmlScanError::EmptyName { at }) => {
                                return Err(GeectlError::new(
                                    ErrorKind::ServerError,
                                    format!(
                                        "unexpected OBS response: empty tag name in <{element}> at offset {}",
                                        tag_end + at
                                    ),
                                ));
                            }
                            Err(XmlScanError::InvalidName { at }) => {
                                return Err(GeectlError::new(
                                    ErrorKind::ServerError,
                                    format!(
                                        "unexpected OBS response: invalid tag name in <{element}> at offset {}",
                                        tag_end + at
                                    ),
                                ));
                            }
                        }
                    }
                } else {
                    // Any other child is skipped whole, deliberately:
                    // real meta carries settings outside the typed
                    // model (lock, publish, build flags), and the
                    // write path preserves them. The gate rejects
                    // only content the readers would misread, so a
                    // modeled tag hidden in one is still rejected:
                    // the descendant readers would find it there.
                    if let Some((tag, rel)) = hidden_tag(&inner[after_name..elem_end]) {
                        return Err(hidden_modeled_tag(tag, after_name + rel));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The bodies of the `<!-- ... -->` comments that are direct
/// children of the scanned text, in file order: the text between
/// `<!--` and `-->`, verbatim. A comment inside a child element
/// belongs to that element, not to the enclosing one, so the walk
/// skips whole child elements and collects only the comments
/// between them. A comment that never terminates, or an element
/// that never closes, ends the scan: the callers that need a
/// well-formed document fail it themselves before collecting.
pub(crate) fn xml_direct_comments(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for child in XmlChildren::new(text) {
        match child {
            Ok(XmlChild::Comment { text: comment, .. }) => {
                out.push(&comment["<!--".len()..comment.len() - "-->".len()]);
            }
            Ok(XmlChild::CloseTag { .. }) | Err(_) => break,
            Ok(_) => {}
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::build::xml_attr;
    use crate::obs::build::xml_split_element;

    const META: &str = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>";

    #[test]
    fn parse_and_render_round_trips_a_meta_document() {
        let doc = XmlDoc::parse(META).unwrap();
        assert_eq!(doc.render(), META);
    }

    #[test]
    fn parse_round_trips_non_ascii_text() {
        // Non-ASCII titles and descriptions: the element scanner
        // steps over the text one character at a time, and stepping
        // a byte at a time would land inside a multi-byte character
        // and panic on the next slice.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Příliš žluťoučký kůň</title><description>Ünïcödé — — —</description></package>";
        let doc = XmlDoc::parse(meta).unwrap();
        assert_eq!(doc.render(), meta);
    }

    #[test]
    fn scan_element_skips_a_longer_name_with_the_same_prefix() {
        // `<packageX>` is not a nested `<package>`: the scanner
        // steps past the longer name, then over the multi-byte
        // title text, and still finds the matching close tag.
        let doc =
            XmlDoc::parse("<package><packageX/><title>Žluťoučký kůň</title></package>").unwrap();
        assert_eq!(
            doc.render(),
            "<package><packageX/><title>Žluťoučký kůň</title></package>"
        );
    }

    #[test]
    fn parse_keeps_a_cdata_section_as_an_opaque_child() {
        let doc = XmlDoc::parse("<project><![CDATA[junk]]><title>T</title></project>").unwrap();
        assert_eq!(
            doc.render(),
            "<project><![CDATA[junk]]><title>T</title></project>"
        );
        assert_eq!(doc.child_names(), vec!["title"]);
        assert!(doc.has_content());
        assert!(XmlDoc::parse("<project><![CDATA[never closed</project>").is_err());
    }

    #[test]
    fn child_returns_the_first_matching_element() {
        let doc = XmlDoc::parse(META).unwrap();
        assert_eq!(
            doc.child("devel").as_deref(),
            Some("<devel project=\"test:devel\"/>")
        );
        assert_eq!(
            doc.child("person").as_deref(),
            Some("<person userid=\"alice\" role=\"maintainer\"/>")
        );
        assert!(doc.child("missing").is_none());
    }

    #[test]
    fn child_names_lists_direct_child_elements() {
        let doc = XmlDoc::parse(META).unwrap();
        assert_eq!(
            doc.child_names(),
            vec!["title", "description", "devel", "person", "lock"]
        );
    }

    #[test]
    fn child_names_skips_comments_processing_instructions_and_text() {
        let doc = XmlDoc::parse(
            "<project>text<!-- a comment --><?pi data?><title>T</title><!--x--><description>D</description></project>",
        )
        .unwrap();
        assert_eq!(doc.child_names(), vec!["title", "description"]);
    }

    #[test]
    fn truncate_at_element_drops_the_match_and_after() {
        let mut inner =
            XmlDoc::parse("<patches><topadd name=\"top.patch\"/><apply name=\"bad.patch\"/><delete name=\"gone\"/></patches>")
                .unwrap();
        assert!(inner.truncate_at_element(&["apply", "delete"]));
        assert_eq!(
            inner.render(),
            "<patches><topadd name=\"top.patch\"/></patches>"
        );
        assert!(inner.has_elements());
        // A second truncation finds nothing more to drop.
        assert!(!inner.truncate_at_element(&["apply", "delete"]));
    }

    #[test]
    fn truncate_at_element_false_without_a_match() {
        let mut inner = XmlDoc::parse("<patches><topadd name=\"top.patch\"/></patches>").unwrap();
        assert!(!inner.truncate_at_element(&["apply", "delete"]));
        assert_eq!(
            inner.render(),
            "<patches><topadd name=\"top.patch\"/></patches>"
        );
    }

    #[test]
    fn has_elements_ignores_text_and_comments() {
        let doc = XmlDoc::parse("<package>text<!-- comment --></package>").unwrap();
        assert!(!doc.has_elements());
        assert!(doc.child("title").is_none());
        let doc = XmlDoc::parse("<package><title>Test</title></package>").unwrap();
        assert!(doc.has_elements());
    }

    #[test]
    fn remove_root_attr_drops_the_attribute_and_its_space() {
        let mut doc = XmlDoc::parse(META).unwrap();
        doc.remove_root_attr("project");
        assert_eq!(
            doc.render(),
            "<package name=\"test-pkgA\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>"
        );
        // Removing an absent attribute changes nothing.
        doc.remove_root_attr("project");
        assert_eq!(doc.root_attr("project"), None);
        // Removing the first attribute leaves a well-formed tag.
        let mut doc = XmlDoc::parse("<link rev=\"42\" package=\"srcpkg\"/>").unwrap();
        doc.remove_root_attr("rev");
        assert_eq!(doc.render(), "<link package=\"srcpkg\"/>");
    }

    #[test]
    fn remove_elements_drops_only_the_named_ones() {
        let mut doc = XmlDoc::parse(META).unwrap();
        doc.remove_elements("devel");
        doc.remove_elements("person");
        doc.remove_elements("lock");
        assert_eq!(
            doc.render(),
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>"
        );
        // Removing an absent element is a no-op, not an error.
        doc.remove_elements("devel");
        assert!(!doc.render().contains("<devel"));
    }

    #[test]
    fn has_element_with_attr_matches_name_and_value() {
        let doc = XmlDoc::parse(META).unwrap();
        assert!(doc.has_element_with_attr("person", "userid", "alice"));
        assert!(doc.has_element_with_attr("person", "role", "maintainer"));
        assert!(!doc.has_element_with_attr("person", "userid", "bob"));
        assert!(!doc.has_element_with_attr("person", "missing", "alice"));
        assert!(!doc.has_element_with_attr("devel", "userid", "alice"));
        // A `name=` inside an earlier attribute's value must not match.
        let doc = XmlDoc::parse(
            "<project><repository description=\"name=x\" name=\"standard\"/></project>",
        )
        .unwrap();
        assert!(doc.has_element_with_attr("repository", "name", "standard"));
        assert!(!doc.has_element_with_attr("repository", "name", "x"));
    }

    #[test]
    fn remove_elements_with_attr_drops_only_the_matching_ones() {
        let mut doc = XmlDoc::parse(
            "<project name=\"p\"><repository name=\"standard\"><arch>x86_64</arch></repository><repository name=\"ports\"><arch>aarch64</arch></repository></project>",
        )
        .unwrap();
        assert!(doc.remove_elements_with_attr("repository", "name", "ports"));
        assert_eq!(
            doc.render(),
            "<project name=\"p\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>"
        );
        // Removing an absent name reports false and changes nothing.
        assert!(!doc.remove_elements_with_attr("repository", "name", "ports"));
        assert!(!doc.remove_elements_with_attr("repository", "name", "missing"));
        assert!(doc.remove_elements_with_attr("repository", "name", "standard"));
        assert_eq!(doc.render(), "<project name=\"p\"></project>");
    }

    #[test]
    fn append_element_adds_a_child_and_uncloses_a_self_closing_root() {
        let mut doc = XmlDoc::parse("<project name=\"p\"/>").unwrap();
        assert!(doc.self_closing);
        doc.append_element("<repository name=\"standard\"><arch>x86_64</arch></repository>")
            .unwrap();
        assert!(!doc.self_closing);
        assert_eq!(
            doc.render(),
            "<project name=\"p\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>"
        );
        // Appending again adds a second element, it does not replace.
        doc.append_element("<repository name=\"ports\"><arch>aarch64</arch></repository>")
            .unwrap();
        assert_eq!(doc.render().matches("<repository").count(), 2);
        // A fragment that is not a single element is rejected.
        assert!(doc.append_element("not xml").is_err());
        assert!(doc.append_element("<a/><b/>").is_err());
        assert!(doc.append_element("<repository>").is_err());
        // A prolog-prefixed fragment is rejected too: it would embed
        // the prolog mid-document.
        assert!(
            doc.append_element("<?xml version=\"1.0\"?><repository name=\"x\"/>")
                .is_err()
        );
    }

    #[test]
    fn set_root_attr_replaces_and_appends() {
        let mut doc = XmlDoc::parse(META).unwrap();
        doc.set_root_attr("project", "test:target");
        assert!(doc.render().contains("project=\"test:target\""));
        doc.set_root_attr("name", "renamed");
        assert!(doc.render().contains("name=\"renamed\""));
        // An escaped value is written escaped.
        doc.set_root_attr("project", "a&b");
        assert!(doc.render().contains("project=\"a&amp;b\""));
    }

    #[test]
    fn replace_or_insert_element_replaces_and_appends() {
        let mut doc = XmlDoc::parse(META).unwrap();
        doc.replace_or_insert_element("build", "<build><disable/></build>")
            .unwrap();
        assert!(doc.render().contains("<build><disable/></build>"));
        // Replacing again swaps the element, it does not duplicate it.
        doc.replace_or_insert_element("build", "<build><enable/></build>")
            .unwrap();
        assert_eq!(doc.render().matches("<build>").count(), 1);
        assert!(doc.render().contains("<build><enable/></build>"));
    }

    #[test]
    fn replace_or_insert_element_preserves_position() {
        // Replacing a middle child keeps it in place: the old
        // remove-then-push moved it to the end, reordering the
        // document and causing a spurious extra PUT on the next
        // no-change comparison.
        let mut doc = XmlDoc::parse(META).unwrap();
        doc.replace_or_insert_element("devel", "<devel project=\"test:other\"/>")
            .unwrap();
        assert_eq!(
            doc.render(),
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:other\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>"
        );
    }

    #[test]
    fn replace_or_insert_element_rejects_a_wrong_element() {
        let mut doc = XmlDoc::parse(META).unwrap();
        assert!(
            doc.replace_or_insert_element("build", "<publish><disable/></publish>")
                .is_err()
        );
        assert!(doc.replace_or_insert_element("build", "not xml").is_err());
        assert!(doc.replace_or_insert_element("build", "<build>").is_err());
        // A prolog-prefixed fragment is rejected too: it would embed
        // the prolog mid-document.
        assert!(
            doc.replace_or_insert_element(
                "build",
                "<?xml version=\"1.0\"?><build><disable/></build>"
            )
            .is_err()
        );
    }

    #[test]
    fn xml_root_element_judges_misc_around_the_root() {
        // A multibyte PI target is misc, not a panic: the
        // reserved-target check judges bytes, never a char
        // boundary slice. Before and after the root alike.
        assert!(xml_root_element("<?\u{e9}\u{e9}?><status code=\"ok\"/>", "status").is_some());
        assert!(xml_root_element("<status code=\"ok\"/><?\u{e9}\u{e9}?>", "status").is_some());
        // The exact xml-stylesheet target is the standard
        // exception, as in XmlDoc::parse; every other xml*
        // target is reserved, before and after the root.
        assert!(
            xml_root_element(
                "<?xml-stylesheet type=\"text/xsl\" href=\"a\"?><status code=\"ok\"/>",
                "status"
            )
            .is_some()
        );
        assert!(
            xml_root_element(
                "<status code=\"ok\"/><?xml-stylesheet href=\"a\"?>",
                "status"
            )
            .is_some()
        );
        for body in [
            "<?xmlfoo?><status code=\"ok\"/>",
            "<?XMLfoo?><status code=\"ok\"/>",
            "<?xml-stylesheetx?><status code=\"ok\"/>",
            "<status code=\"ok\"/><?xmlfoo?>",
            // A declaration is only a declaration at the very
            // start: after a comment or after the root it is
            // reserved-target misc and refuses.
            "<!--c--><?xml version=\"1.0\"?><status code=\"ok\"/>",
            "<status code=\"ok\"/><?xml version=\"1.0\"?>",
            "<?xml version=\"1.0\"?><?xml version=\"1.0\"?><status code=\"ok\"/>",
        ] {
            assert!(xml_root_element(body, "status").is_none(), "{body:?}");
        }
        // Declaration and BOM at the start are the prolog shape.
        assert!(
            xml_root_element(
                "\u{feff}<?xml version=\"1.0\"?>\n<status code=\"ok\"/>",
                "status"
            )
            .is_some()
        );
        assert!(xml_root_element("\u{feff}<status code=\"ok\"/>", "status").is_some());
        // A plain DOCTYPE is misc; an internal subset is not:
        // its entities could spell values the document does
        // not plainly carry. A bracket inside a quoted literal
        // is literal text, not a subset.
        assert!(xml_root_element("<!DOCTYPE status><status code=\"ok\"/>", "status").is_some());
        assert!(
            xml_root_element(
                "<!DOCTYPE status SYSTEM \"a[b\"><status code=\"ok\"/>",
                "status"
            )
            .is_some()
        );
        assert!(
            xml_root_element(
                "<!DOCTYPE status [<!ENTITY x \"ok\">]><status code=\"&x;\"/>",
                "status"
            )
            .is_none()
        );
        // A duplicate or malformed root attribute refuses at
        // the envelope, for every root-document reader.
        assert!(xml_root_element("<status code=\"ok\" code=\"failed\"/>", "status").is_none());
        assert!(xml_root_element("<status code=\"ok\" stray/>", "status").is_none());
    }

    #[test]
    fn xml_tag_attribute_judging_covers_malformed_shapes() {
        for tag in [
            "a=\"1\" a=\"2\"",
            // An assignment abutting the previous one.
            "a=\"1\"b=\"2\"",
            // Non-XML whitespace is not a separator.
            "a=\"1\"\u{a0}b=\"2\"",
            "a=\"1\"\u{c}b=\"2\"",
            // Bare and unquoted occurrences.
            "b=\"2\" a",
            "a=1",
            "a=\"1\" b",
        ] {
            assert!(xml_tag_has_duplicate_or_malformed_attr(tag), "{tag:?}");
            assert!(xml_tag_attributes(tag).is_none(), "{tag:?}");
        }
        // The element-name form and the empty-element slash
        // are not attributes to judge.
        for tag in [
            "a=\"1\"",
            "a=\"1\"/",
            "a=\"1\" /",
            // The empty-element slash however spaced or
            // repeated, and a stray slash abutting the name,
            // as the walk reads them.
            "a=\"1\"//",
            "/ a=\"1\"",
            " a = \"1\" b='2' ",
            "status code=\"ok\"",
        ] {
            assert!(!xml_tag_has_duplicate_or_malformed_attr(tag), "{tag:?}");
        }
        // Raw values survive for the caller to entity-judge:
        // a known entity is the value it spells, an unknown
        // one is refused by the entity check, never decoded
        // into fabricated text here.
        assert_eq!(
            xml_tag_attributes("a=\"x&amp;y\" b=\"2\""),
            Some(vec![
                ("a".to_string(), "x&amp;y".to_string()),
                ("b".to_string(), "2".to_string()),
            ])
        );
        assert!(xml_valid_entity_refs("x&amp;y"));
        assert!(!xml_valid_entity_refs("x&foo;y"));
        // A row carrying a duplicate attribute is malformed,
        // never read first-wins.
        assert!(xml_elements("<result code=\"a\" code=\"b\"/>", "result").is_err());
        assert!(xml_elements("<result code=\"a\"/>", "result").is_ok());
    }

    #[test]
    fn strip_xml_misc_around_root_judges_reserved_pis() {
        assert_eq!(
            strip_xml_misc_around_root("<?xml-stylesheet href=\"a\"?><link a=\"b\"/>"),
            "<link a=\"b\"/>"
        );
        // Reserved targets and a declaration after the root
        // are not misc to skip: the input stands unchanged
        // for the strict parser to refuse.
        for body in [
            "<?xmlfoo?><link a=\"b\"/>",
            "<link a=\"b\"/><?xmlfoo?>",
            "<link a=\"b\"/><?xml version=\"1.0\"?>",
            "<!--c--><?xml version=\"1.0\"?><link a=\"b\"/>",
        ] {
            assert_eq!(strip_xml_misc_around_root(body), body, "{body:?}");
        }
    }

    #[test]
    fn strip_xml_misc_around_root_skips_comments_and_pis() {
        assert_eq!(
            strip_xml_misc_around_root("<!-- c --><link a=\"b\"/><!-- d -->"),
            "<link a=\"b\"/>"
        );
        assert_eq!(
            strip_xml_misc_around_root("<?xml version=\"1.0\"?><link a=\"b\"/>"),
            "<link a=\"b\"/>"
        );
        // Unplaceable input returns unchanged: no root element, an
        // unterminated comment, junk after the root.
        assert_eq!(strip_xml_misc_around_root("no xml here"), "no xml here");
        assert_eq!(
            strip_xml_misc_around_root("<!-- unterminated <link/>"),
            "<!-- unterminated <link/>"
        );
        assert_eq!(strip_xml_misc_around_root("<link/> junk"), "<link/> junk");
    }

    #[test]
    fn parse_handles_a_self_closing_root_and_inserting_a_child() {
        let mut doc = XmlDoc::parse("<link project=\"a\" package=\"b\"/>").unwrap();
        assert!(doc.self_closing);
        assert_eq!(doc.render(), "<link project=\"a\" package=\"b\"/>");
        doc.replace_or_insert_element("apply", "<apply name=\"fix.diff\"/>")
            .unwrap();
        assert!(!doc.self_closing);
        assert_eq!(
            doc.render(),
            "<link project=\"a\" package=\"b\"><apply name=\"fix.diff\"/></link>"
        );
    }

    #[test]
    fn parse_keeps_comments_and_text_verbatim() {
        let xml = "<package name=\"p\"><!-- a note --><title>T</title>\n  <description>D</description></package>";
        let doc = XmlDoc::parse(xml).unwrap();
        assert_eq!(doc.render(), xml);
        let mut doc = doc;
        doc.remove_elements("title");
        assert!(doc.render().contains("<!-- a note -->"));
    }

    #[test]
    fn parse_rejects_malformed_documents() {
        // Unclosed root.
        assert!(XmlDoc::parse("<package name=\"p\"><title>T</title>").is_err());
        // Mismatched close.
        assert!(XmlDoc::parse("<package name=\"p\"></project>").is_err());
        // Junk after the root.
        assert!(XmlDoc::parse("<package name=\"p\"/> extra").is_err());
        // Unclosed child element.
        assert!(XmlDoc::parse("<package name=\"p\"><title>T</package>").is_err());
        // No root element at all.
        assert!(XmlDoc::parse("").is_err());
        assert!(XmlDoc::parse("just text").is_err());
        // Unterminated root tag.
        assert!(XmlDoc::parse("<package name=\"p\"").is_err());
        // A longer name is not the root close.
        assert!(XmlDoc::parse("<package name=\"p\"></packages>").is_err());
    }

    #[test]
    fn parse_skips_a_prolog() {
        let doc = XmlDoc::parse("<?xml version=\"1.0\"?><package name=\"p\"/>").unwrap();
        assert_eq!(doc.render(), "<package name=\"p\"/>");
    }

    #[test]
    fn xml_attr_blank_reads_unicode_whitespace_only_values_as_blank() {
        // Space, tab, and NBSP are all attribute whitespace: a
        // value of only those carries nothing and reads as absent.
        assert!(xml_attr_blank(" "));
        assert!(xml_attr_blank("  \t "));
        assert!(xml_attr_blank("\u{a0}"));
        // A value with real content keeps its surrounding spaces:
        // only an all-whitespace value is blank, nothing is trimmed.
        assert!(!xml_attr_blank(" foo "));
    }

    #[test]
    fn xml_content_blank_reads_only_the_four_xml_whitespace_characters_as_blank() {
        assert!(xml_content_blank(""));
        assert!(xml_content_blank("  \t\r\n "));
        // NBSP is character data, not whitespace.
        assert!(!xml_content_blank("\u{a0}"));
        assert!(!xml_content_blank(" x "));
    }

    #[test]
    fn xml_unescape_replaces_ampersand_last() {
        // `&amp;lt;` is an escaped `&lt;`, not a `<`: unescaping
        // `&amp;` first would read it as a literal `<`.
        assert_eq!(xml_unescape("&amp;lt;"), "&lt;");
        assert_eq!(xml_unescape("&lt;"), "<");
        assert_eq!(xml_unescape("&amp;"), "&");
    }

    #[test]
    fn xml_unescape_decodes_numeric_references() {
        // The single shared implementation decodes numeric character
        // references too: the old xml.rs copy left them verbatim.
        assert_eq!(xml_unescape("&#65;"), "A");
        assert_eq!(xml_unescape("&#x41;"), "A");
        assert_eq!(xml_unescape("&#X41;"), "A");
        assert_eq!(xml_unescape("&#65;&#x42;"), "AB");
        // Unknown entities and a bare `&` still pass through verbatim.
        assert_eq!(xml_unescape("&nbsp;"), "&nbsp;");
        assert_eq!(xml_unescape("a & b"), "a & b");
    }

    #[test]
    fn find_attr_decodes_numeric_references() {
        // An attribute read through XmlDoc decodes the same way as the
        // parse_* functions: a numeric reference is a character, not
        // literal text.
        assert_eq!(
            find_attr("name=\"&#65;pple\"", "name").as_deref(),
            Some("Apple")
        );
    }

    #[test]
    fn find_attr_unescapes_exactly_once() {
        // `&amp;amp;` is one escaped ampersand plus the literal
        // text `amp;`: a single unescape yields `&amp;`, never
        // `&` — a second unescape would corrupt it.
        assert_eq!(
            find_attr("name=\"a &amp;amp; b\"", "name").as_deref(),
            Some("a &amp; b")
        );
        assert_eq!(
            find_attr("name=\"a &amp; b\"", "name").as_deref(),
            Some("a & b")
        );
        // `&amp;lt;` is `&lt;` once read: a second unescape would
        // turn it into `<`, so the reader unescapes once, not once
        // for the blank check and once for the return.
        assert_eq!(
            find_attr("name=\"&amp;lt;\"", "name").as_deref(),
            Some("&lt;")
        );
    }

    #[test]
    fn find_attr_reads_a_blank_value_as_absent() {
        // Blank means absent, the same rule `tag_attr` applies: a
        // whitespace-only value — literal or escaped — is no value.
        assert_eq!(find_attr("srcmd5=\" \"", "srcmd5"), None);
        assert_eq!(find_attr("srcmd5=\"&#32;\"", "srcmd5"), None);
        assert_eq!(
            find_attr("srcmd5=\"abc\"", "srcmd5").as_deref(),
            Some("abc")
        );
    }

    #[test]
    fn find_attr_ignores_a_name_inside_an_earlier_quoted_value() {
        // `project=` inside the details value must not match: the
        // real `project` attribute follows it.
        assert_eq!(
            find_attr("details=\"see project=x\" project=\"foo\"", "project").as_deref(),
            Some("foo")
        );
        // Whitespace around `=` is the same attribute.
        assert_eq!(
            find_attr("project = \"foo\"", "project").as_deref(),
            Some("foo")
        );
        assert_eq!(
            find_attr("project= \"foo\"", "project").as_deref(),
            Some("foo")
        );
        // A malformed first occurrence does not stop the scan: the
        // well-formed later one wins.
        assert_eq!(
            find_attr("project=bad project=\"foo\"", "project").as_deref(),
            Some("foo")
        );
        // Either quote style works.
        assert_eq!(
            find_attr("project='foo'", "project").as_deref(),
            Some("foo")
        );
    }

    #[test]
    fn nested_same_name_elements_parse_whole() {
        // A <build> containing a nested <build> is pathological, but
        // the depth count must keep the outer element whole.
        let xml = "<package name=\"p\"><build><build><disable/></build></build></package>";
        let doc = XmlDoc::parse(xml).unwrap();
        assert_eq!(doc.render(), xml);
    }

    #[test]
    fn xml_unescape_reverses_escape() {
        assert_eq!(xml_unescape("plain"), "plain");
        assert_eq!(xml_unescape("a &amp; b"), "a & b");
        assert_eq!(xml_unescape("&lt;tag&gt;"), "<tag>");
        assert_eq!(xml_unescape("&quot;q&quot;"), "\"q\"");
        assert_eq!(xml_unescape("&apos;a&apos;"), "'a'");
        assert_eq!(xml_unescape("&#65;"), "A");
        assert_eq!(xml_unescape("&#x41;"), "A");
        // Unknown entities and a bare `&` pass through verbatim.
        assert_eq!(xml_unescape("&nbsp;"), "&nbsp;");
        assert_eq!(xml_unescape("a & b"), "a & b");
        assert_eq!(xml_unescape("a &"), "a &");
    }

    #[test]
    fn xml_escape_escapes_the_five_xml_specials() {
        // `tests/test__private_api.py::TestXmlEscape` pins the same
        // five escapes (`<`, `>`, `'`, `"`, `&`).
        assert_eq!(xml_escape("<"), "&lt;");
        assert_eq!(xml_escape(">"), "&gt;");
        assert_eq!(xml_escape("'"), "&apos;");
        assert_eq!(xml_escape("\""), "&quot;");
        assert_eq!(xml_escape("&"), "&amp;");
        assert_eq!(xml_escape("a<b>&\"c\""), "a&lt;b&gt;&amp;&quot;c&quot;");
    }

    #[test]
    fn xml_unescape_decodes_named_and_numeric_entities() {
        assert_eq!(
            xml_unescape("a &amp; b &lt; c &gt; d &quot;e&quot; &apos;f&apos;"),
            "a & b < c > d \"e\" 'f'"
        );
        assert_eq!(xml_unescape("&#65;&#x42;"), "AB");
        assert_eq!(xml_unescape("&amp;lt;"), "&lt;");
        assert_eq!(xml_unescape("plain text"), "plain text");
        assert_eq!(xml_unescape("&bogus; stays"), "&bogus; stays");
    }

    #[test]
    fn xml_unescape_decodes_entities_and_leaves_unknown_ones() {
        assert_eq!(xml_unescape("a &amp; b"), "a & b");
        assert_eq!(xml_unescape("&lt;tag&gt; &quot;x&quot;"), "<tag> \"x\"");
        assert_eq!(xml_unescape("&#65;&#x42;"), "AB");
        assert_eq!(xml_unescape("a &nosuch; b"), "a &nosuch; b");
        assert_eq!(xml_unescape("a &amp;amp; b"), "a &amp; b");
        assert_eq!(xml_unescape("plain"), "plain");
        assert_eq!(xml_unescape("a & b"), "a & b");
    }

    #[test]
    fn xml_elements_ignores_a_gt_inside_a_quoted_value() {
        let body = "<resultlist><result project=\"a\" code=\"broken\" details=\"a > b\" dirty=\"true\"/><result project=\"b\" code=\"published\"/></resultlist>";
        let found = xml_elements(body, "result").unwrap();
        assert_eq!(found.len(), 2);
        let (tag, _) = xml_split_element(found[0], "result");
        assert_eq!(xml_attr(tag, "dirty").as_deref(), Some("true"));
    }

    #[test]
    fn xml_unescape_decodes_uppercase_hex_references() {
        assert_eq!(xml_unescape("&#X41;&#x42;"), "AB");
    }

    #[test]
    fn xml_elements_finds_full_elements_and_ignores_prefix_names() {
        let body = "<resultlist><result project=\"a\"/><resultlistx/><result project=\"b\">x</result></resultlist>";
        let found = xml_elements(body, "result").unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], "<result project=\"a\"/>");
        assert_eq!(found[1], "<result project=\"b\">x</result>");
        assert!(xml_elements(body, "status").unwrap().is_empty());
    }

    #[test]
    fn xml_elements_rejects_an_unterminated_element() {
        // An element with no closing tag is a server error, not a
        // shorter list: a truncated document must never read as a
        // smaller matrix.
        // A complete element followed by an unterminated one is an
        // error, not a one-element list.
        assert!(xml_elements("<result project=\"a\"/><result project=\"b\">x", "result").is_err());
        assert!(xml_elements("<resultlist><result project=\"a\"", "result").is_err());
        assert!(xml_elements("<resultlist><result project=\"a\">x", "result").is_err());
    }

    #[test]
    fn xml_child_elements_reads_direct_children_only() {
        let inner = "<package name=\"a\"><pkgdep>x</pkgdep></package><cycle><package name=\"b\"/></cycle><package name=\"c\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 2);
        assert!(found[0].contains("name=\"a\""));
        assert!(found[1].contains("name=\"c\""));
    }

    #[test]
    fn xml_child_elements_skips_nested_same_name_elements() {
        let inner = "<package name=\"a\"><package name=\"inner\"/></package><package name=\"b\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 2);
        assert!(found[0].contains("name=\"a\""));
        assert!(found[0].contains("name=\"inner\""));
    }

    #[test]
    fn xml_child_elements_rejects_malformed_remainders() {
        // Every former fail-open break site is an error now: an
        // unterminated child, comment, processing instruction, or
        // markup, a missing tag end, an empty tag name, and a stray
        // closing tag at this level.
        assert!(xml_child_elements("<package name=\"a\"><pkgdep>x</pkgdep>", "package").is_err());
        assert!(xml_child_elements("<!-- never closed", "package").is_err());
        assert!(xml_child_elements("<?pi never closed", "package").is_err());
        assert!(xml_child_elements("<!DOCTYPE never closed", "package").is_err());
        assert!(xml_child_elements("<package name=\"a\"", "package").is_err());
        assert!(xml_child_elements("</package>", "package").is_err());
        assert!(xml_child_elements("<></>", "package").is_err());
        assert!(xml_child_elements("<package name=\"a\"/><></>", "package").is_err());
    }

    #[test]
    fn xml_child_elements_errors_name_the_fault() {
        // The shared construct scan reports the fault; the collect
        // policy renders it in its own coarse terms — the searched
        // name for anything unterminated, no offsets.
        let err = xml_child_elements("<package name=\"a\"", "package").unwrap_err();
        assert!(
            err.context.contains("unterminated <package> element"),
            "{}",
            err.context
        );
        let err = xml_child_elements("</package>", "package").unwrap_err();
        assert!(
            err.context.contains("stray closing tag in element content"),
            "{}",
            err.context
        );
        let err = xml_child_elements("<></>", "package").unwrap_err();
        assert!(
            err.context.contains("empty tag name in element content"),
            "{}",
            err.context
        );
    }

    #[test]
    fn xml_child_elements_skips_cdata_sections() {
        // A CDATA section is opaque character data: a `>` or a
        // `<!--` inside it neither ends a tag nor opens a comment,
        // and its content is never a collected comment.
        let inner = "<![CDATA[ a > <!-- ]]><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        let inner = "<a><![CDATA[ a > <!-- ]]></a><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            xml_direct_comments("<![CDATA[ a > <!-- ]]><!-- real -->"),
            vec![" real "]
        );
        // An unterminated CDATA section fails the file, like an
        // unterminated comment.
        assert!(xml_child_elements("<a><![CDATA[ never closed</a>", "package").is_err());
    }

    #[test]
    fn xml_descendant_spans_survives_deep_nesting() {
        // The descendant search walks an explicit stack, not the
        // call stack: a hostile deeply-nested document must not
        // abort the process. Verified against the old recursion:
        // 2,500 levels passed, 3,000 aborted the test thread with
        // a stack overflow. Each level gets its own tag name, so
        // finding an element's end stays cheap per level instead
        // of re-scanning the whole subtree for a repeated name.
        let depth = 3_000;
        let mut body = String::new();
        for level in 0..depth {
            body.push_str(&format!("<n{level}>"));
        }
        body.push_str("<target/>");
        for level in (0..depth).rev() {
            body.push_str(&format!("</n{level}>"));
        }
        // `XmlScanError` carries no `Debug`, so no `unwrap` here.
        let spans = match xml_descendant_spans(&body, "target") {
            Ok(spans) => spans,
            Err(_) => panic!("deep nesting must parse"),
        };
        assert_eq!(spans.len(), 1);
        assert!(spans[0].4);
    }

    #[test]
    fn xml_element_span_skips_a_nested_tag_whole() {
        // A `<!--` inside a nested tag's quoted attribute value
        // is not a comment opener: the tag is skipped whole and
        // its close still ends the element.
        let inner = "<a><b title=\"<!--\">x</b></a>";
        assert_eq!(
            xml_element_span(inner, 0, "a").map(|(_, end)| end),
            Some(inner.len())
        );
        let inner = "<a><b title=\"<!--\">x</b></a><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("name=\"p\""));
    }

    #[test]
    fn xml_element_span_bare_lt_in_text_still_parses() {
        // A bare `<` in element text is not a tag: the element
        // still ends at its own close tag. That holds for `<`
        // followed by a digit, `-`, or `.` too: those can appear
        // in a name but never start one. A stored `_service`
        // parameter value carries such text.
        let inner = "<title>1 < 2</title><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        let inner = "<a>text <</a><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            xml_element_span("<a>1 <2</a>", 0, "a").map(|(_, end)| end),
            Some(11)
        );
        let inner = "<title>needs <2GB RAM</title><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        let inner = "<a>a <- b</a><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        let inner = "<a>a <. b</a><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        // An unterminated nested tag is bare text too: the `<b`
        // in `<b</a>` has no `>` of its own, so the element still
        // ends at its own close tag.
        assert_eq!(
            xml_element_span("<a>text <b</a>", 0, "a").map(|(_, end)| end),
            Some(14)
        );
        assert_eq!(
            xml_element_span("<a>a <b c</a>", 0, "a").map(|(_, end)| end),
            Some(13)
        );
        // The same-name branch has the same guard.
        assert_eq!(
            xml_element_span("<a>a <a b</a>", 0, "a").map(|(_, end)| end),
            Some(13)
        );
        assert_eq!(
            xml_element_span("<a>text <a</a>", 0, "a").map(|(_, end)| end),
            Some(14)
        );
    }

    #[test]
    fn parse_preserves_unknown_elements_and_attribute_spelling_verbatim() {
        // The load-bearing editor property: unknown elements,
        // attribute order, quoting, comments, processing
        // instructions, CDATA, and entities survive an edit
        // byte-for-byte; only the edited element changes.
        let xml = "<package project='p' name=\"n\"  weird = \"a>b\"><unknown a='1' b=\"2\">keep <b>me</b> &amp; <![CDATA[<x>]]></unknown><!-- c <title> --><?pi data?><title>Old</title></package>";
        let mut doc = XmlDoc::parse(xml).unwrap();
        assert_eq!(doc.render(), xml);
        doc.replace_or_insert_element("title", "<title>New</title>")
            .unwrap();
        assert_eq!(
            doc.render(),
            xml.replace("<title>Old</title>", "<title>New</title>")
        );
        doc.set_root_attr("name", "renamed");
        assert!(
            doc.render()
                .contains("project='p' name=\"renamed\"  weird = \"a>b\"")
        );
    }

    #[test]
    fn xml_child_elements_skips_comments_carrying_markup() {
        // A comment is skipped to `-->`, not to the first `>`: a
        // comment carrying an element — including a closing tag for
        // the element being scanned — is opaque text, never a child
        // and never a close.
        let inner = "<package name=\"a\"><!-- <package name=\"x\">y</package> --><pkgdep>z</pkgdep></package><package name=\"b\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 2);
        assert!(found[0].contains("name=\"a\""));
        assert!(found[0].contains("pkgdep"));
        assert!(found[1].contains("name=\"b\""));
        // A comment carrying only a `>` is skipped whole as well.
        let inner = "<!-- a > b --><package name=\"a\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn xml_reject_stray_text_accepts_whitespace_children_and_comments() {
        assert!(xml_reject_stray_text("", "repository", "OBS project meta response").is_ok());
        assert!(
            xml_reject_stray_text(
                "\n  <arch>x86_64</arch>\n  <path project=\"p\" repository=\"r\"/>\n",
                "repository",
                "OBS project meta response"
            )
            .is_ok()
        );
        assert!(
            xml_reject_stray_text(
                "<!-- note --><arch>x86_64</arch><?pi data?>",
                "repository",
                "OBS project meta response"
            )
            .is_ok()
        );
        // Text left after a whole child is still stray, CDATA or not.
        assert!(
            xml_reject_stray_text(
                "<arch><![CDATA[x]]></arch>]]>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_text_between_children() {
        assert!(
            xml_reject_stray_text(
                "stray<arch>x86_64</arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch>x86_64</arch>stray",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch>x86_64</arch> stray <path project=\"p\" repository=\"r\"/>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text("   stray   ", "repository", "OBS project meta response")
                .is_err()
        );
        // NBSP is character data, not whitespace: it is stray text.
        assert!(
            xml_reject_stray_text(
                "<arch>x86_64</arch>\u{a0}",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_any_cdata_section() {
        assert!(
            xml_reject_stray_text(
                "<![CDATA[stray]]>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text("<![CDATA[]]>", "repository", "OBS project meta response")
                .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch>x86_64</arch><![CDATA[x]]>",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_cdata_inside_a_modeled_child() {
        // The readers decode entities only, so a section here would read
        // as the literal wrapper. The `<![CDATA[x></arch>]]>` shape still
        // ends the child where the CDATA-aware walk says it ends.
        assert!(
            xml_reject_stray_text(
                "<arch><![CDATA[x86_64]]></arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch><![CDATA[x></arch>]]></arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<archfilter><![CDATA[x86_64]]></archfilter>",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<pubkey><![CDATA[key]]></pubkey>",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
        // A section inside a child no reader reads as a value is
        // skipped with the child.
        assert!(
            xml_reject_stray_text(
                "<status><![CDATA[x]]></status>",
                "repository",
                "OBS project meta response"
            )
            .is_ok()
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_markup_inside_a_modeled_child() {
        // The readers return the child's text verbatim (entities
        // only), so a comment, processing instruction, or nested
        // tag inside a modeled text child would read as the literal
        // value — including a close-looking sequence inside the
        // comment or CDATA section, which the descendant readers
        // would also truncate on.
        assert!(
            xml_reject_stray_text(
                "<arch>x<!-- c --></arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch>x<!-- </arch> --></arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch><![CDATA[</arch>]]></arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch><b>x86_64</b></arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch>x<?pi data?></arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<archfilter>x<!-- </archfilter> --></archfilter>",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<pubkey>key<!-- </pubkey> --></pubkey>",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
        // Plain text with entities still parses: only literal
        // markup is rejected.
        assert!(
            xml_reject_stray_text(
                "<arch>x86_64</arch>",
                "repository",
                "OBS project meta response"
            )
            .is_ok()
        );
        assert!(
            xml_reject_stray_text(
                "<archfilter>x86_64&amp;arm</archfilter>",
                "download",
                "OBS project meta response"
            )
            .is_ok()
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_a_modeled_tag_hidden_in_skipped_content() {
        // The descendant readers search raw text, so a modeled tag
        // hidden in a comment, a processing instruction, or another
        // child would still be read as a value: the gate rejects
        // any occurrence in skipped content, markup or not.
        assert!(
            xml_reject_stray_text(
                "<!-- <arch>x86_64</arch> -->",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<foo><arch>x86_64</arch></foo>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<path project=\"p\" repository=\"r\"><arch>x86_64</arch></path>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<?pi <arch>x86_64</arch> ?>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<download url=\"https://example.com\"><arch>x86_64</arch></download>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<!-- <download url=\"https://example.com\"/> -->",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<foo><path project=\"p\" repository=\"r\"/></foo>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<!-- <archfilter>x86_64</archfilter> -->",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<master url=\"https://example.com\"><pubkey>key</pubkey></master>",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<foo><master url=\"https://example.com\"/></foo>",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
        // Skipped content without a modeled tag still parses: a
        // plain comment, and an unmodeled child carrying neither a
        // modeled tag nor a section the readers would find.
        assert!(
            xml_reject_stray_text("<!-- note -->", "repository", "OBS project meta response")
                .is_ok()
        );
        assert!(
            xml_reject_stray_text(
                "<foo><bar>x</bar></foo>",
                "repository",
                "OBS project meta response"
            )
            .is_ok()
        );
        assert!(
            xml_reject_stray_text(
                "<status><![CDATA[x]]></status>",
                "repository",
                "OBS project meta response"
            )
            .is_ok()
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_a_modeled_tag_hidden_at_project_level() {
        // The project parser reads its modeled children with the
        // same descendant readers, so a modeled tag hidden in a
        // comment, a processing instruction, or another child would
        // still be read as a value: the gate rejects any occurrence
        // in skipped content, markup or not.
        assert!(
            xml_reject_stray_text(
                "<!-- <repository name=\"hidden\"><arch>x86_64</arch></repository> -->",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<foo><repository name=\"hidden\"/></foo>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<!-- <devel project=\"d:p\"/> -->",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<!-- <title>Hidden</title> -->",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<!-- <person userid=\"x\" role=\"maintainer\"/> -->",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<?pi <repository name=\"hidden\"/> ?>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        // Skipped content without a modeled tag still parses.
        assert!(
            xml_reject_stray_text(
                "<!-- note --><repository name=\"r\"/>",
                "project",
                "OBS project meta response"
            )
            .is_ok()
        );
        assert!(
            xml_reject_stray_text(
                "<foo><bar>x</bar></foo>",
                "project",
                "OBS project meta response"
            )
            .is_ok()
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_markup_inside_a_project_text_child() {
        // The readers return the child's text verbatim (entities
        // only), so a comment, processing instruction, nested tag,
        // or CDATA section inside a project text child would read
        // as the literal value.
        assert!(
            xml_reject_stray_text(
                "<title>See <b>x</b></title>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<title><![CDATA[Foo]]></title>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<title><![CDATA[</title>]]></title>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<title>x<!-- </title> --></title>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<description>x<?pi data?></description>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        // Plain text with entities still parses: only literal
        // markup is rejected.
        assert!(
            xml_reject_stray_text(
                "<title>Foo &amp; Bar</title>",
                "project",
                "OBS project meta response"
            )
            .is_ok()
        );
        assert!(
            xml_reject_stray_text(
                "<description>plain text</description>",
                "project",
                "OBS project meta response"
            )
            .is_ok()
        );
    }

    #[test]
    fn xml_reject_stray_text_accepts_comments_and_whitespace_at_project_level() {
        assert!(xml_reject_stray_text("", "project", "OBS project meta response").is_ok());
        assert!(
            xml_reject_stray_text(
                "\n  <title>Factory</title>\n  <!-- note -->\n  <repository name=\"standard\"/>\n",
                "project",
                "OBS project meta response"
            )
            .is_ok()
        );
    }

    #[test]
    fn xml_reject_stray_text_errors_carry_the_offset_in_the_element() {
        let err = xml_reject_stray_text(
            "stray<arch>x86_64</arch>",
            "repository",
            "OBS project meta response",
        )
        .unwrap_err();
        assert!(
            err.context
                .contains("stray text in <repository> at offset 0"),
            "{}",
            err.context
        );
        let err = xml_reject_stray_text(
            "<arch>x86_64</arch><![CDATA[x]]>",
            "repository",
            "OBS project meta response",
        )
        .unwrap_err();
        assert!(
            err.context
                .contains("CDATA section in <repository> at offset 19"),
            "{}",
            err.context
        );
        let err = xml_reject_stray_text(
            "<arch><![CDATA[x86_64]]></arch>",
            "repository",
            "OBS project meta response",
        )
        .unwrap_err();
        assert!(
            err.context
                .contains("CDATA section in <arch> in <repository> at offset 6"),
            "{}",
            err.context
        );
        let err = xml_reject_stray_text(
            "<!-- never closed",
            "repository",
            "OBS project meta response",
        )
        .unwrap_err();
        assert!(
            err.context
                .contains("unterminated content in <repository> at offset 0"),
            "{}",
            err.context
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_malformed_remainders() {
        // A `-->` overlapping the comment opener (`<!-->`,
        // `<!--->`) is not a terminator, it is an unterminated
        // comment: the search starts past the `!--` opener, as in
        // `xml_child_elements` and `xml_element_span`.
        assert!(xml_reject_stray_text("<!-->", "repository", "OBS project meta response").is_err());
        assert!(
            xml_reject_stray_text("<!--->", "repository", "OBS project meta response").is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch>x86_64</arch><!-->",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<!-- never closed",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<?pi never closed",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<arch>x86_64</arch",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text("</arch>", "repository", "OBS project meta response").is_err()
        );
        assert!(xml_reject_stray_text("<></>", "repository", "OBS project meta response").is_err());
    }

    #[test]
    fn xml_direct_comments_collects_only_direct_children() {
        // Direct comments in file order, with `>` inside one.
        assert_eq!(
            xml_direct_comments("a<!-- one --><b/><!-- two -->c"),
            vec![" one ", " two "]
        );
        assert!(xml_direct_comments("no comments here").is_empty());
        // A comment inside a child element belongs to that
        // element, not to the enclosing text.
        assert_eq!(
            xml_direct_comments("<param>x<!-- inner --></param><!-- outer -->"),
            vec![" outer "]
        );
        assert!(xml_direct_comments("<extra><!-- deep --></extra>").is_empty());
        // A `<!--` inside a quoted attribute value is not a
        // comment opener: the element is skipped whole, and the
        // real comment after it is still collected.
        assert_eq!(
            xml_direct_comments("<param name=\"<!--\">x</param><!-- real -->"),
            vec![" real "]
        );
        // An unterminated comment ends the scan: the tail is not a
        // body, and the complete comment before it still is.
        assert_eq!(
            xml_direct_comments("<!-- done --><!-- never closed"),
            vec![" done "]
        );
    }

    #[test]
    fn xml_direct_comments_degenerate_openers_end_the_scan() {
        // `<!-->` and `<!--->` are not terminated comments: the
        // `-->` in them overlaps the opener, so the scan ends and
        // nothing after them is collected. An empty comment
        // (`<!---->`) still collects as an empty body.
        assert!(xml_direct_comments("<!-->").is_empty());
        assert!(xml_direct_comments("<!--->").is_empty());
        assert_eq!(xml_direct_comments("<!-- done --><!-->"), vec![" done "]);
        assert_eq!(xml_direct_comments("<!-- done --><!--->"), vec![" done "]);
        assert_eq!(xml_direct_comments("<!---->"), vec![""]);
    }

    #[test]
    fn xml_child_elements_degenerate_comments_are_unterminated() {
        // A degenerate comment opener fails the file, like any
        // unterminated comment: it must not swallow the child
        // that follows it.
        assert!(xml_child_elements("<!--><package name=\"a\"/>", "package").is_err());
        assert!(xml_child_elements("<!---><package name=\"a\"/>", "package").is_err());
    }

    #[test]
    fn skip_xml_prolog_skips_a_prolog_and_nothing_else() {
        assert_eq!(skip_xml_prolog("<a/>").unwrap(), "<a/>");
        assert_eq!(
            skip_xml_prolog("<?xml version=\"1.0\" encoding=\"UTF-8\"?><a/>").unwrap(),
            "<a/>"
        );
        // Bare prolog, and whitespace/newline between prolog and element.
        assert_eq!(skip_xml_prolog("<?xml?><a/>").unwrap(), "<a/>");
        assert_eq!(
            skip_xml_prolog("<?xml version=\"1.0\"?>\n<a/>").unwrap(),
            "<a/>"
        );
        // A prolog that never terminates is an error, not a missing document.
        assert!(skip_xml_prolog("<?xml version=\"1.0\" <a/>").is_err());
        assert!(skip_xml_prolog("<?xml version=\"1.0\"").is_err());
        // `<?xmlfoo` is not a prolog at all.
        assert!(skip_xml_prolog("<?xmlfoo version=\"1.0\"?><a/>").is_err());
        // Leading whitespace is the caller's job: the input is expected trimmed.
        assert_eq!(skip_xml_prolog("  <a/>").unwrap(), "  <a/>");
    }

    #[test]
    fn xml_elements_ignores_elements_hidden_in_comments_and_cdata() {
        // The descendant extraction reads through the shared child
        // walk: a `<result>` inside a comment or a CDATA section is
        // opaque text, never an element.
        let body = "<!-- <result project=\"a\"/> --><result project=\"b\"/>";
        let found = xml_elements(body, "result").unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("project=\"b\""));
        let body = "<![CDATA[<result project=\"a\"/>]]><result project=\"b\"/>";
        let found = xml_elements(body, "result").unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("project=\"b\""));
        // A match nested in another element is still found: the walk
        // descends through non-matching elements.
        let body = "<wrapper><result project=\"c\"/></wrapper>";
        let found = xml_elements(body, "result").unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("project=\"c\""));
    }

    #[test]
    fn xml_elements_reads_nested_same_name_elements_whole() {
        // The shared walk counts nesting, so a match nested in a
        // match reads as one whole element instead of truncating at
        // the first close tag.
        let body = "<result><result>x</result></result>";
        let found = xml_elements(body, "result").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0], "<result><result>x</result></result>");
    }

    #[test]
    fn xml_reject_stray_text_rejects_text_inside_attribute_only_children() {
        // The readers take an attribute-only child by its attributes
        // alone, so text inside one would vanish: the gate rejects
        // it, at every level the gate covers.
        assert!(
            xml_reject_stray_text(
                "<path project=\"a\" repository=\"b\">junk</path>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<releasetarget project=\"a\" repository=\"b\">junk</releasetarget>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<hostsystem project=\"a\" repository=\"b\">junk</hostsystem>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<master url=\"https://example.com\">junk</master>",
                "download",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<devel project=\"a\">junk</devel>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<person userid=\"alice\" role=\"maintainer\">junk</person>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<group groupid=\"g\" role=\"maintainer\">junk</group>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
        // Whitespace alone inside one is not text.
        assert!(
            xml_reject_stray_text(
                "<path project=\"a\" repository=\"b\">  \n </path>",
                "repository",
                "OBS project meta response"
            )
            .is_ok()
        );
        // A CDATA section or a nested element inside one is rejected
        // the same way.
        assert!(
            xml_reject_stray_text(
                "<path project=\"a\" repository=\"b\"><![CDATA[junk]]></path>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        assert!(
            xml_reject_stray_text(
                "<path project=\"a\" repository=\"b\"><b>junk</b></path>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
        // A modeled tag hidden in a comment inside one is still
        // rejected.
        assert!(
            xml_reject_stray_text(
                "<path project=\"a\" repository=\"b\"><!-- <arch>x</arch> --></path>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
    }

    #[test]
    fn xml_reject_stray_text_rejects_a_modeled_tag_hidden_in_a_tag_attribute() {
        // A modeled tag hiding in an attribute value would still be
        // found by the descendant readers, so the gate checks every
        // child's tag span past its own name.
        assert!(
            xml_reject_stray_text(
                "<title foo='<repository name=\"x\"/>'>t</title>",
                "project",
                "OBS project meta response"
            )
            .is_err()
        );
    }

    #[test]
    fn xml_reject_stray_text_skips_unmodeled_children_deliberately() {
        // Unmodeled children are skipped, not rejected: real meta
        // carries settings outside the typed model, and the write
        // path preserves them. The skip holds at every level the
        // gate covers, for an unknown child, for the settings real
        // meta carries, and for a nested element of the gated
        // element's own name — as long as no modeled tag hides
        // inside.
        for (inner, element) in [
            ("<foo>x</foo>", "project"),
            ("<foo>x</foo>", "repository"),
            ("<foo>x</foo>", "download"),
            ("<lock><enable/></lock>", "project"),
            ("<build><disable/></build>", "project"),
            ("<project name=\"x\"><foo>y</foo></project>", "project"),
        ] {
            assert!(
                xml_reject_stray_text(inner, element, "OBS project meta response").is_ok(),
                "{inner} in <{element}>"
            );
        }
        // A modeled tag hidden inside a skipped child is still
        // rejected: the descendant readers would find it there.
        for (inner, element, tag) in [
            ("<foo><title>t</title></foo>", "project", "title"),
            (
                "<project name=\"x\"><title>t</title></project>",
                "project",
                "title",
            ),
            ("<foo><arch>x86_64</arch></foo>", "repository", "arch"),
        ] {
            let err =
                xml_reject_stray_text(inner, element, "OBS project meta response").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.context
                    .contains(&format!("hidden <{tag}> in <{element}>")),
                "{inner} in <{element}>: {}",
                err.context
            );
        }
    }

    #[test]
    fn parse_skips_whitespace_between_prolog_and_root() {
        // The ordinary pretty-printed shape: declaration, newline,
        // root. An unknown child survives an edit verbatim.
        let mut doc =
            XmlDoc::parse("<?xml version=\"1.0\"?>\n<package name='n'><unknown a='1'/></package>")
                .unwrap();
        doc.set_root_attr("name", "ok");
        assert_eq!(
            doc.render(),
            "<package name='ok'><unknown a='1'/></package>"
        );
        for xml in [
            "<?xml version=\"1.0\"?>\r\n\t <package/>",
            "<?pi data?>\n<package/>",
            "\n<package/>\n",
        ] {
            assert!(XmlDoc::parse(xml).is_ok(), "{xml:?}");
        }
        // Non-whitespace junk after the prolog still refuses, NBSP
        // is not XML whitespace, and an `xml*` instruction target
        // other than exact `xml-stylesheet` is not a prolog.
        for xml in [
            "<?xml version=\"1.0\"?>junk<package/>",
            "<?xml version=\"1.0\"?>\u{a0}<package/>",
            "<?xmlfoo?><package/>",
            "<?XMLfoo?><package/>",
            "<?xml-stylesheetx?><package/>",
            "<?xml-styleshee?><package/>",
            "\u{a0}<package/>",
            "<package/>\u{a0}",
            "<?xml version=\"1.0\"?><?xml version=\"1.0\"?><package/>",
            "<!--c--><package/>",
        ] {
            assert!(XmlDoc::parse(xml).is_err(), "{xml:?}");
        }
        assert_eq!(
            skip_xml_prolog("<?xml version=\"1.0\"?>\u{a0}<p/>").unwrap(),
            "\u{a0}<p/>"
        );
    }

    #[test]
    fn parse_rejects_doctype_inside_the_root() {
        for xml in [
            "<package><!DOCTYPE foo><title>T</title></package>",
            "<package><?xml version=\"1.0\"?></package>",
            "<!DOCTYPE package><package/>",
        ] {
            assert!(XmlDoc::parse(xml).is_err(), "{xml:?}");
        }
        assert!(
            xml_reject_stray_text(
                "<!DOCTYPE foo><arch>x86_64</arch>",
                "repository",
                "OBS project meta response"
            )
            .is_err()
        );
    }

    #[test]
    fn malformed_attribute_occurrence_recovers_the_well_formed_one() {
        for tag in [
            "name= name='good'",
            "<package name= name='good'/>",
            "name = name = 'good'",
            "name=bad name='good'",
            "name name='good'",
            "name=\nname='good'",
            "name= other='v' name='good'",
            "weird= name='good'",
            "name= name= name='good'",
        ] {
            assert_eq!(find_attr(tag, "name").as_deref(), Some("good"), "{tag:?}");
        }
        // Recovery never crosses into a child element, and a quoted
        // `<` stays part of its value with following attributes
        // still readable.
        assert_eq!(find_attr("name= <child name='evil'/>", "name"), None);
        assert_eq!(
            find_attr("entry name='a<b' other='v'", "name").as_deref(),
            Some("a<b")
        );
        assert_eq!(
            find_attr("entry name='a<b' other='v'", "other").as_deref(),
            Some("v")
        );
        // First well-formed occurrence wins.
        assert_eq!(find_attr("name='a' name='b'", "name").as_deref(), Some("a"));
    }

    #[test]
    fn set_root_attr_never_appends_beside_a_malformed_occurrence() {
        for (xml, expected) in [
            ("<package name= name='good'/>", "<package name='ok'/>"),
            ("<package name = name = 'good'/>", "<package name = 'ok'/>"),
            ("<package name=bad name='good'/>", "<package name='ok'/>"),
            ("<package name=/>", "<package name=\"ok\"/>"),
            ("<package name=bad/>", "<package name=\"ok\"/>"),
            ("<package name/>", "<package name=\"ok\"/>"),
            (
                "<package weird= name='good'/>",
                "<package weird= name='ok'/>",
            ),
        ] {
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("name", "ok");
            assert_eq!(doc.render(), expected, "{xml:?}");
        }
    }

    #[test]
    fn remove_root_attr_removes_every_occurrence_of_the_exact_name() {
        for (xml, attr, expected) in [
            ("<package name= name='good'/>", "name", "<package/>"),
            ("<link rev = rev='1'/>", "rev", "<link/>"),
            ("<link rev= rev= rev='1'/>", "rev", "<link/>"),
            (
                "<package name= other='v' name='good'/>",
                "name",
                "<package other='v'/>",
            ),
            ("<package name='good' name=/>", "name", "<package/>"),
            ("<package name name='good'/>", "name", "<package/>"),
            // A longer malformed attribute ending in the name is
            // never partially deleted.
            ("<link xrev= rev='1'/>", "rev", "<link xrev=/>"),
            (
                "<package target_project= project='good'/>",
                "project",
                "<package target_project=/>",
            ),
        ] {
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr(attr);
            assert_eq!(doc.render(), expected, "{xml:?}");
        }
    }

    #[test]
    fn xml_attr_names_lists_malformed_occurrences_for_the_gate() {
        // Multibyte, digit-led, and non-XML-whitespace-separated
        // malformed names list, so the unmodeled-content gate sees
        // them instead of a typed rewrite dropping them silently.
        for (tag, expected) in [
            (" name='r' \u{e9}\u{e9}= ", vec!["name", "\u{e9}\u{e9}"]),
            ("<x \u{e9}\u{e9}=bar/>", vec!["\u{e9}\u{e9}"]),
            ("<x 1weird=bar/>", vec!["1weird"]),
            ("<x name='r'\u{a0}weird=bar/>", vec!["name", "weird"]),
            ("<x name='r'\u{b}weird=bar/>", vec!["name", "weird"]),
            ("<x name='r' \u{2003}weird=bar/>", vec!["name", "weird"]),
            (
                "<x name='r'\u{e9}\u{e9}=bar/>",
                vec!["name", "\u{e9}\u{e9}"],
            ),
            ("<x \u{1f600}=bar name='r'/>", vec!["\u{1f600}", "name"]),
            // A slash-prefixed token lists verbatim, so the gate
            // refuses it rather than reading it as the attribute.
            ("<x /name='r'/>", vec!["/name"]),
            ("<x name='r' /b=bar/>", vec!["name", "/b"]),
            // A bare name with no `=` is not an attribute.
            ("entry name='foo' stray", vec!["name"]),
        ] {
            assert_eq!(xml_attr_names(tag), expected, "{tag:?}");
        }
        assert_eq!(find_attr("<x /name='r'/>", "name"), None);
    }

    #[test]
    fn unclosed_quote_keeps_preceding_attributes_and_reads_none() {
        assert_eq!(find_attr("<x name='unclosed>", "name"), None);
        assert_eq!(
            find_attr("<x other='v' name='unclosed>", "other").as_deref(),
            Some("v")
        );
        assert_eq!(find_attr("<x other='v' name='unclosed>", "name"), None);
        assert_eq!(
            xml_attr_names("<x other='v' name='unclosed>"),
            vec!["other", "name"]
        );
        assert_eq!(find_attr("name='r' weird='x", "name").as_deref(), Some("r"));
        assert_eq!(find_attr("name='r' weird='x", "weird"), None);
        assert_eq!(xml_attr_names("name='r' weird='x"), vec!["name", "weird"]);
    }

    #[test]
    fn xml_elements_recovers_after_a_bare_or_invalid_construct() {
        for (body, expected) in [
            ("<x <b>y</b>", vec!["<b>y</b>"]),
            ("<x <b/>", vec!["<b/>"]),
            ("<a href='v' <b>x</b></a>", vec!["<b>x</b>"]),
            ("<a>1 < 2 <b>x</b></a>", vec!["<b>x</b>"]),
            ("<<b>x</b>", vec!["<b>x</b>"]),
            ("<!-- <b> --><b>x</b>", vec!["<b>x</b>"]),
            ("<?pi <b> ?><b>x</b>", vec!["<b>x</b>"]),
            // An unterminated comment hides what follows it.
            ("<!-- <b>x</b>", vec![]),
        ] {
            assert_eq!(xml_elements(body, "b").unwrap(), expected, "{body:?}");
        }
        // Mismatched nesting closing an ancestor above the searched
        // element is an error, not a span past the close. The
        // searched element's own close over an unclosed inner
        // element is the pinned leniency.
        assert_eq!(
            xml_elements("<b><c>x</b></c>", "b").unwrap(),
            vec!["<b><c>x</b>"]
        );
        for body in ["<a><b>x</a></b>", "<a><b>x</a><b>y</b>"] {
            assert!(xml_elements(body, "b").is_err(), "{body:?}");
        }
    }

    #[test]
    fn xml_has_markup_sees_a_marker_inside_a_tag() {
        assert!(xml_has_markup("<arch <!-- x --> >x</arch>", "<!--"));
        assert!(xml_has_markup("<arch <?pi?> >x</arch>", "<?"));
        assert!(xml_has_markup("</x <!-- --> >", "<!--"));
        assert!(xml_has_markup("<x a=<!-- --> >", "<!--"));
        assert!(xml_has_markup("<x <!--", "<!--"));
        // Inside a quoted value or CDATA the marker is literal.
        assert!(!xml_has_markup("<x a='<!--'/>", "<!--"));
        assert!(!xml_has_markup("<x a=\"<?\"/>", "<?"));
        assert!(!xml_has_markup("<![CDATA[<!--]]>", "<!--"));
        assert!(xml_has_markup("' <!--c-->", "<!--"));
    }

    #[test]
    fn has_content_counts_nbsp_as_character_data() {
        assert!(
            XmlDoc::parse("<package>\u{a0}</package>")
                .unwrap()
                .has_content()
        );
        assert!(
            !XmlDoc::parse("<package> \n</package>")
                .unwrap()
                .has_content()
        );
    }

    #[test]
    fn parse_multibyte_pi_target_and_bom() {
        // A processing-instruction target is judged on bytes, never
        // sliced at a fixed index: a multibyte target whose third
        // byte is not a char boundary is an ordinary instruction.
        for xml in [
            "<?\u{e9}\u{e9}x?><package/>",
            "<?\u{e9}\u{e9}?><package/>",
            "<?ab\u{e9}?><package/>",
            "<?\u{1f600}?><package/>",
            "<?x\u{1f600}?><package/>",
            "<?xm\u{301}l?><package/>",
            "<?xml-stylesheet type='text/xsl' href='a'?>\n<package/>",
            "<?XML-STYLESHEET type='text/xsl' href='a'?>\n<package/>",
            "<?Xml-StyleSheet type='text/xsl' href='a'?>\n<package/>",
        ] {
            assert_eq!(
                XmlDoc::parse(xml).unwrap().render(),
                "<package/>",
                "{xml:?}"
            );
        }
        // A leading BOM is stripped in the event walk, so every
        // span agrees with the text: declaration, instruction,
        // root, and children all render clean, and an edit lands
        // on the attribute it names.
        for (xml, expected) in [
            ("\u{feff}<package name='n'/>", "<package name='n'/>"),
            (
                "\u{feff}<?xml version=\"1.0\"?><package name='n'/>",
                "<package name='n'/>",
            ),
            ("\u{feff}<?pi?><package/>", "<package/>"),
            (
                "\u{feff}<package><title>T</title></package>",
                "<package><title>T</title></package>",
            ),
            ("\u{feff}\u{feff}<package/>", "<package/>"),
        ] {
            let mut doc = XmlDoc::parse(xml).unwrap();
            assert_eq!(doc.render(), expected, "{xml:?}");
            doc.set_root_attr("name", "ok");
            assert!(
                doc.render().contains("name='ok'") || !expected.contains("name="),
                "{xml:?}"
            );
        }
        assert_eq!(
            xml_elements("\u{feff}<b>x</b>", "b").unwrap(),
            vec!["<b>x</b>"]
        );
        assert_eq!(
            strip_xml_misc_around_root("\u{feff}<link a='b'/>"),
            "<link a='b'/>"
        );
        assert_eq!(
            skip_xml_prolog("\u{feff}<?xml version=\"1.0\"?><p/>").unwrap(),
            "<p/>"
        );
        // A BOM-prefixed fragment appends without embedding the
        // BOM mid-document; a prolog behind a BOM still refuses.
        let mut doc = XmlDoc::parse("<package/>").unwrap();
        doc.append_element("\u{feff}<child/>").unwrap();
        assert_eq!(doc.render(), "<package><child/></package>");
        assert!(doc.append_element("\u{feff}<?pi?><child/>").is_err());
    }

    #[test]
    fn malformed_token_removal_consumes_dangling_tokens() {
        // Removing or setting a malformed occurrence takes its
        // whole unquoted run with it: dangling `=` tokens, a slash
        // in the run, and a non-XML-whitespace separator in the
        // value position never dangle or join what follows.
        for (xml, attr, removed, set) in [
            (
                "<package name=bad =other name='good'/>",
                "name",
                "<package/>",
                "<package name='ok'/>",
            ),
            (
                "<package name= = =bad/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=bad ==other/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=bad/other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name= bad/other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=bad/ other='v'/>",
                "name",
                "<package other='v'/>",
                "<package other='v' name=\"ok\"/>",
            ),
            (
                "<package name= =other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name==other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=\u{a0}'good'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=\u{b}'good'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=bad =other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name===bad/other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=bad//other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=/other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name= /other='v'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name=bad 'good'/>",
                "name",
                "<package/>",
                "<package name=\"ok\"/>",
            ),
            (
                "<package name= = bad name='good'/>",
                "name",
                "<package/>",
                "<package name='ok'/>",
            ),
            (
                "<package name= = other='v' name='good'/>",
                "name",
                "<package other='v'/>",
                "<package other='v' name='ok'/>",
            ),
            (
                "<package name=bad\u{a0}other='v'/>",
                "name",
                "<package \u{a0}other='v'/>",
                "<package \u{a0}other='v' name=\"ok\"/>",
            ),
            // A removal that would join the element name or a
            // previous attribute to a following attribute keeps a
            // separator space instead.
            (
                "<package name=other='v'/>",
                "name",
                "<package other='v'/>",
                "<package other='v' name=\"ok\"/>",
            ),
            (
                "<package name='good'other='v'/>",
                "name",
                "<package other='v'/>",
                "<package name='ok'other='v'/>",
            ),
            (
                "<package other='v'name='good'/>",
                "other",
                "<package name='good'/>",
                "<package other='ok'name='good'/>",
            ),
            // A non-XML-whitespace separator before an occurrence
            // goes with the occurrence it separates.
            (
                "<package name='r'\u{a0}weird=bar/>",
                "weird",
                "<package name='r'/>",
                "<package name='r' weird=\"ok\"/>",
            ),
            (
                "<package a='1'\u{a0}name='good'/>",
                "name",
                "<package a='1'/>",
                "<package a='1'\u{a0}name='ok'/>",
            ),
        ] {
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr(attr);
            assert_eq!(doc.render(), removed, "remove {attr} from {xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr(attr, "ok");
            assert_eq!(doc.render(), set, "set {attr} on {xml:?}");
        }
        // The dangling token is not an attribute of its own: the
        // gate lists only the malformed occurrence, and removing
        // the dangling name is a no-op.
        assert_eq!(
            xml_attr_names("<package name=bad =other='v'/>"),
            vec!["name"]
        );
        let mut doc = XmlDoc::parse("<package name=bad =other name='good'/>").unwrap();
        doc.remove_root_attr("other");
        assert_eq!(doc.render(), "<package name=bad =other name='good'/>");
        assert_eq!(
            find_attr("<package a='1'\u{a0}name='good'/>", "name").as_deref(),
            Some("good")
        );
    }

    #[test]
    fn unclosed_quote_pairing_across_constructs_reads_none() {
        // A quote closed only by a following construct's quote
        // reads markup as the value: the occurrence is malformed,
        // the attributes before it survive, in whole-tag, bare,
        // and double-quote forms alike.
        for tag in [
            "<x a='1' c='unclosed> <y b='2'/>",
            "<entry a='1' c='unclosed><child b='2'/></entry>",
            "a='1' c='unclosed <y b='2'/>",
            "<x a=\"1\" c=\"unclosed> <y b=\"2\"/>",
            "<x c='unclosed c='good'>",
            "<x a='1' c='unclosed>other='v'>",
        ] {
            assert_eq!(find_attr(tag, "c"), None, "{tag:?}");
        }
        assert_eq!(
            find_attr("<x a='1' c='unclosed> <y b='2'/>", "a").as_deref(),
            Some("1")
        );
        assert_eq!(
            xml_attr_names("<x a='1' c='unclosed> <y b='2'/>"),
            vec!["a", "c"]
        );
        // The repair state survives the recovery retry: the
        // unclosed occurrence after a recovered malformed one is
        // still malformed, not a value running to the repair.
        assert_eq!(
            find_attr("<x name= a='1' c='unclosed>", "a").as_deref(),
            Some("1")
        );
        assert_eq!(find_attr("<x name= a='1' c='unclosed>", "c"), None);
        // Recovery never crosses into a child element, whole-tag
        // or bare, and an apostrophe in an unquoted token does not
        // open a quote that hides the child.
        assert_eq!(
            find_attr("<entry name= <child name='evil'/></entry>", "name"),
            None
        );
        assert_eq!(find_attr("name=bad' <child name='evil'/>", "name"), None);
        assert_eq!(
            find_attr("<x name= other='v' <child name='evil'/>", "name"),
            None
        );
        assert_eq!(
            find_attr("<x name= other='v' <child name='evil'/>", "other").as_deref(),
            Some("v")
        );
        // Legit quoted markup characters with following attributes
        // still read whole, and an apostrophe in an unquoted token
        // does not hide a later unclosed quote from the repair.
        assert_eq!(
            find_attr("<x a='1' c='a>b' d='2'>", "c").as_deref(),
            Some("a>b")
        );
        assert_eq!(
            find_attr("<x a='1' c='a>b' d='2'>", "d").as_deref(),
            Some("2")
        );
        assert_eq!(
            find_attr("entry name='a<b' other='v'", "name").as_deref(),
            Some("a<b")
        );
        assert_eq!(
            find_attr("<x a='1' b=don't c='unclosed>", "a").as_deref(),
            Some("1")
        );
        assert_eq!(find_attr("<x a='1' b=don't c='unclosed>", "c"), None);
        assert_eq!(
            xml_attr_names("<x a='1' b=don't c='unclosed>"),
            vec!["a", "b", "c"]
        );
    }

    #[test]
    fn crossing_quote_stops_the_scan_before_the_following_construct() {
        // The crossing occurrence is malformed and nothing after
        // its closing quote is this tag's attribute: the following
        // construct's later attributes neither list nor read, in
        // whole-tag, whole-element, bare, and double-quote forms.
        for tag in [
            "<x a='1' c='unclosed> <y b='2' d='3'/>",
            "<x a='1' c='unclosed><y b='2' d='3'/></x>",
            "a='1' c='unclosed <y b='2' d='3'/>",
            "<x a='1' c=\"unclosed> <y b=\"2\" d=\"3\"/>",
        ] {
            assert_eq!(find_attr(tag, "a").as_deref(), Some("1"), "{tag:?}");
            assert_eq!(find_attr(tag, "c"), None, "{tag:?}");
            assert_eq!(find_attr(tag, "d"), None, "{tag:?}");
            assert_eq!(xml_attr_names(tag), vec!["a", "c"], "{tag:?}");
        }
        let tag = "<x c='unclosed> <y name='evil' other='v'/>";
        assert_eq!(find_attr(tag, "name"), None);
        assert_eq!(find_attr(tag, "other"), None);
        assert_eq!(xml_attr_names(tag), vec!["c"]);
    }

    #[test]
    fn legit_quoted_lt_survives_a_later_malformed_attribute() {
        // A quoted `<` followed by a separator or an assignment is
        // a value, even when a still-later attribute is malformed:
        // crossing is judged on the value and what abuts its
        // closing quote, never on a later iterator error.
        for tag in [
            "<x c='a<b' d=bad>",
            "<x c='a<b' d='2' e=bad>",
            "<x c='a<b' d>",
            "<x c='a<b' d= >",
            "c='a<b' d=bad",
            "<x c=\"a<b\" d=bad>",
            "<x a='1' c='a<b' d=bad e='2'>",
        ] {
            assert_eq!(find_attr(tag, "c").as_deref(), Some("a<b"), "{tag:?}");
        }
        assert_eq!(xml_attr_names("<x c='a<b' d=bad>"), vec!["c", "d"]);
        assert_eq!(
            find_attr("<x c='a<b'other='v'>", "c").as_deref(),
            Some("a<b")
        );
        assert_eq!(
            find_attr("<x c='a<b'other='v'>", "other").as_deref(),
            Some("v")
        );
        // The write path replaces the legit value in place instead
        // of treating it as malformed and appending beside it.
        let mut doc = XmlDoc::parse("<package name='a<b' other=bad/>").unwrap();
        assert_eq!(doc.root_attr("name").as_deref(), Some("a<b"));
        doc.set_root_attr("name", "ok");
        assert_eq!(doc.render(), "<package name='ok' other=bad/>");
    }

    #[test]
    fn stray_spaced_slash_lists_and_removes_with_its_neighbor() {
        // A whitespace-separated token of slashes alone is a
        // malformed occurrence the gate lists verbatim, like the
        // `/other` token, and removing either neighbor takes it
        // along so no stray slash survives unlisted.
        for (xml, names, removed) in [
            (
                "<package name=bad / other='v'/>",
                vec!["name", "/", "other"],
                "<package other='v'/>",
            ),
            (
                "<package name='good' / other='v'/>",
                vec!["name", "/", "other"],
                "<package other='v'/>",
            ),
            (
                "<package name=bad // other='v'/>",
                vec!["name", "//", "other"],
                "<package other='v'/>",
            ),
            ("<package / name='good'/>", vec!["/", "name"], "<package/>"),
            (
                "<package name='good' / / other='v'/>",
                vec!["name", "/", "other"],
                "<package other='v'/>",
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(
                find_attr(xml, "other").as_deref(),
                if xml.contains("other") {
                    Some("v")
                } else {
                    None
                },
                "{xml:?}"
            );
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), removed, "remove name from {xml:?}");
        }
        // Removing the following attribute takes the slash too.
        let mut doc = XmlDoc::parse("<package name='good' / other='v'/>").unwrap();
        doc.remove_root_attr("other");
        assert_eq!(doc.render(), "<package name='good'/>");
        // Setting a well-formed neighbor replaces its value in
        // place; the slash stays, listed for the gate. Setting a
        // malformed neighbor removes it with the slash and
        // appends clean.
        let mut doc = XmlDoc::parse("<package name='good' / other='v'/>").unwrap();
        doc.set_root_attr("name", "ok");
        assert_eq!(doc.render(), "<package name='ok' / other='v'/>");
        let mut doc = XmlDoc::parse("<package name=bad / other='v'/>").unwrap();
        doc.set_root_attr("name", "ok");
        assert_eq!(doc.render(), "<package other='v' name=\"ok\"/>");
        // The self-closing slash is not a stray token.
        assert_eq!(xml_attr_names("<package name='good'/>"), vec!["name"]);
        assert_eq!(xml_attr_names("<package name='good' />"), vec!["name"]);
        assert_eq!(xml_attr_names("name='good' /"), vec!["name"]);
    }

    #[test]
    fn stray_punctuation_and_quoted_tokens_list_for_the_gate() {
        // The spaced-slash rule is the stray-token rule: a token
        // of `=`/slash punctuation or a quoted token between
        // attributes, and a slash abutting the element name, list
        // verbatim instead of vanishing, and removing a neighbor
        // takes the token along.
        for (xml, names) in [
            ("<x name='good' = other='v'/>", vec!["name", "=", "other"]),
            ("<x = name='good'/>", vec!["=", "name"]),
            (
                "<x name='good' 'junk' other='v'/>",
                vec!["name", "'junk'", "other"],
            ),
            ("<x 'junk' name='good'/>", vec!["'junk'", "name"]),
            ("<x name='good' =/ other='v'/>", vec!["name", "=/", "other"]),
            ("<x name='good' /= other='v'/>", vec!["name", "/=", "other"]),
            ("<x name='good' == other='v'/>", vec!["name", "==", "other"]),
            // A value with no name before its `=` lists the
            // `=` (or the whole punctuation run) and the orphan
            // quoted value as stray tokens, like `='junk'`
            // above; neither is an attribute and the following
            // attribute stays readable.
            (
                "<x name='good' =\"1\" other='v'/>",
                vec!["name", "=", "\"1\"", "other"],
            ),
            (
                "<x name='good' ='1' other='v'/>",
                vec!["name", "=", "'1'", "other"],
            ),
            ("<x =\"1\" name='good'/>", vec!["=", "\"1\"", "name"]),
            (
                "<x name='good' ==\"1\" other='v'/>",
                vec!["name", "==", "\"1\"", "other"],
            ),
            ("<x/ name='good'>", vec!["/", "name"]),
            ("<x// name='good'>", vec!["//", "name"]),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "name").as_deref(), Some("good"), "{xml:?}");
        }
        let mut doc = XmlDoc::parse("<package name='good' = other='v'/>").unwrap();
        doc.remove_root_attr("name");
        assert_eq!(doc.render(), "<package other='v'/>");
        // A spaced punctuation-plus-name token is one malformed
        // occurrence listed whole (`=other`, never just `=`):
        // the orphan assignment is not readable, no phantom
        // occurrence leaks from a quoted value carrying
        // whitespace, and removing a neighbor leaves the token
        // malformed instead of promoting it to an attribute.
        for (xml, names) in [
            (
                "<x name='good' =other='v' other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
            (
                "<x name='good' ==other='v' other2='w'/>",
                vec!["name", "==other", "other2"],
            ),
            (
                "<x name='good' =/other='v' other2='w'/>",
                vec!["name", "=/other", "other2"],
            ),
            (
                "<x name='good' =other='a b' other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
            (
                "<x name='good' =other other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
            (
                "<x name='good' 'junk' =other='v' other2='w'/>",
                vec!["name", "'junk'", "=other", "other2"],
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "other"), None, "{xml:?}");
            assert_eq!(find_attr(xml, "other2").as_deref(), Some("w"), "{xml:?}");
        }
        let mut doc = XmlDoc::parse("<x name='good' =other='v' other2='w'/>").unwrap();
        doc.remove_root_attr("name");
        assert_eq!(doc.render(), "<x =other='v' other2='w'/>");
        let mut doc = XmlDoc::parse("<x name='good' =other='v' other2='w'/>").unwrap();
        doc.remove_root_attr("other2");
        assert_eq!(doc.render(), "<x name='good' =other='v'/>");
        // An assignment abutting the malformed token's value
        // is the following attribute, readable and settable in
        // place, never swallowed by the iterator recovery or
        // left as a phantom fragment; whitespace around the
        // malformed assignment's `=` spans the value whole.
        for (xml, names) in [
            (
                "<x name='good' =other='v'junk='x' other2='w'/>",
                vec!["name", "=other", "junk", "other2"],
            ),
            (
                "<x name='good' =other='v'/junk='x' other2='w'/>",
                vec!["name", "=other", "/junk", "other2"],
            ),
            (
                "<x name='good' =other='a b'junk='x' other2='w'/>",
                vec!["name", "=other", "junk", "other2"],
            ),
            (
                "<x name='good' =other = 'v' other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
            (
                "<x name='good' =other= 'v' other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
            (
                "<x name='good' =other ='v' other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
            (
                "<x name='good' =other = other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "other2").as_deref(), Some("w"), "{xml:?}");
        }
        assert_eq!(
            find_attr("<x name='good' =other='v'junk='x'/>", "junk").as_deref(),
            Some("x")
        );
        let mut doc = XmlDoc::parse("<x name='good' =other='v'junk='x' other2='w'/>").unwrap();
        doc.set_root_attr("junk", "y");
        assert_eq!(
            doc.render(),
            "<x name='good' =other='v'junk='y' other2='w'/>"
        );
        // The abutting remainder after the malformed value is
        // listed whatever its shape, never absorbed into the
        // token span; Unicode whitespace around the `=` is the
        // same separator as XML whitespace; bare attribute
        // text (the iterator-only path) lists the spaced
        // orphan shapes whole.
        for (xml, names) in [
            (
                "<x name='good' =other='v'junk=bad other2='w'/>",
                vec!["name", "=other", "junk", "other2"],
            ),
            (
                "<x name='good' =other='v'junk= other2='w'/>",
                vec!["name", "=other", "junk", "other2"],
            ),
            (
                "<x name='good' =other\u{a0}='v' other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
            (
                "<x name='good' =other = \u{a0}other2='w'/>",
                vec!["name", "=other", "other2"],
            ),
            ("= =other='v' other2='w'", vec!["=", "=other", "other2"]),
            ("= other=bad other2='w'", vec!["=", "other", "other2"]),
            ("=/\"a b\" other2='w'", vec!["=/", "\"a b\"", "other2"]),
            (
                "='v'junk=bad other2='w'",
                vec!["=", "'v'", "junk", "other2"],
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "other2").as_deref(), Some("w"), "{xml:?}");
        }
        // A remainder separated from the malformed value by
        // Unicode whitespace is listed like the ASCII-space
        // form, never absorbed into the recovery span; a
        // value-position assignment carrying Unicode
        // whitespace around its `=` is the following
        // attribute; bare-text orphan shapes list whole.
        for (xml, names) in [
            (
                "<x name='good' =other='v'\u{a0}junk=bad other2='w'/>",
                vec!["name", "=other", "junk", "other2"],
            ),
            (
                "<x name='good' =other=bad\u{a0}junk='x' other2='w'/>",
                vec!["name", "=other", "junk", "other2"],
            ),
            (
                "<x name='good' =other\u{a0}junk=bad other2='w'/>",
                vec!["name", "=other", "junk", "other2"],
            ),
            (
                "<x name='good' = other='v'\u{a0}junk=bad other2='w'/>",
                vec!["name", "=", "other", "junk", "other2"],
            ),
            (
                "<x name='good' =other='a b'\u{a0}junk='x' other2='w'/>",
                vec!["name", "=other", "junk", "other2"],
            ),
            (
                "<x name='good' =other='v'\u{a0}=junk='x' other2='w'/>",
                vec!["name", "=other", "=junk", "other2"],
            ),
            (
                "<x =other = \u{a0}other2\u{a0}='w' name='good'/>",
                vec!["=other", "other2", "name"],
            ),
            (
                "<x =other = other2 =\u{a0}'w' name='good'/>",
                vec!["=other", "other2", "name"],
            ),
            ("= /other='v' other2='w'", vec!["=", "/other", "other2"]),
            ("= other = 'v' other2='w'", vec!["=", "other", "other2"]),
            ("=\u{a0}other='v' other2='w'", vec!["=", "other", "other2"]),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            // Non-XML whitespace between `=` and the quote
            // makes the value malformed, as `name=\u{a0}'good'`
            // already reads; the occurrence still lists.
            let readable = !xml.contains("other2 =\u{a0}");
            assert_eq!(
                find_attr(xml, "other2").as_deref(),
                readable.then_some("w"),
                "{xml:?}"
            );
        }
        let mut doc =
            XmlDoc::parse("<x name='good' =other='v'\u{a0}junk=bad other2='w'/>").unwrap();
        doc.set_root_attr("junk", "y");
        assert_eq!(
            doc.render(),
            "<x name='good' =other='v' other2='w' junk=\"y\"/>"
        );
        // A long nameless-token chain stays bounded: the tail
        // rescan depth caps and the token lists whole instead
        // of recursing without bound; the following attribute
        // stays listed and removing the capped token never
        // takes the self-closing slash with it.
        let chain = format!("<x {} other2='w'/>", "=a='v'".repeat(5000));
        assert!(xml_attr_names(&chain).iter().any(|name| name == "=a"));
        assert!(xml_attr_names(&chain).iter().any(|name| name == "other2"));
        let chain = format!("<x {}/>", "=a='v'".repeat(40));
        let mut doc = XmlDoc::parse(&chain).unwrap();
        doc.remove_root_attr("=a");
        assert!(doc.render().ends_with("/>"), "{}", doc.render());
        // Unicode whitespace is the same separator as XML
        // whitespace in the name/span derivation and the
        // unquoted run: a key carrying it lists the bare token
        // before it and the readable assignment after it, the
        // span covers the whole assignment, and no phantom
        // occurrence leaks from the value. An abutting
        // `=assignment` tail after a complete nameless
        // occurrence lists whole malformed, never promoted by
        // removing its neighbor.
        for sep in [
            '\u{a0}', '\u{2003}', '\u{3000}', '\u{202f}', '\u{2007}', '\u{b}', '\u{c}', '\u{85}',
            '\u{1680}', '\u{2028}', '\u{2029}', '\u{2000}',
        ] {
            let xml = format!("<x junk{sep}more='x' other2='w'/>");
            assert_eq!(xml_attr_names(&xml), vec!["more", "other2"], "{xml:?}");
            assert_eq!(find_attr(&xml, "more").as_deref(), Some("x"), "{xml:?}");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.remove_root_attr("more");
            assert_eq!(doc.render(), "<x junk other2='w'/>", "{xml:?}");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.set_root_attr("more", "y");
            assert_eq!(
                doc.render(),
                format!("<x junk{sep}more='y' other2='w'/>"),
                "{xml:?}"
            );
            let xml = format!("<x name='good' other2{sep}='w'/>");
            assert_eq!(xml_attr_names(&xml), vec!["name", "other2"], "{xml:?}");
            assert_eq!(find_attr(&xml, "other2").as_deref(), Some("w"), "{xml:?}");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.remove_root_attr("other2");
            assert_eq!(doc.render(), "<x name='good'/>", "{xml:?}");
            let xml = format!("<x name='good'{sep}/>");
            assert_eq!(xml_attr_names(&xml), vec!["name"], "{xml:?}");
            let xml = format!("<x name{sep}'good' other2='w'/>");
            assert_eq!(xml_attr_names(&xml), vec!["other2"], "{xml:?}");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.remove_root_attr("other2");
            assert_eq!(doc.render(), format!("<x name{sep}'good'/>"), "{xml:?}");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), "<x other2='w'/>", "{xml:?}");
            let xml = format!("<x name='good' junk=bad{sep}more='x' other2='w'/>");
            assert_eq!(
                xml_attr_names(&xml),
                vec!["name", "junk", "more", "other2"],
                "{xml:?}"
            );
            assert_eq!(find_attr(&xml, "more").as_deref(), Some("x"), "{xml:?}");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.remove_root_attr("junk");
            assert_eq!(
                doc.render(),
                format!("<x name='good' {sep}more='x' other2='w'/>"),
                "{xml:?}"
            );
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.set_root_attr("more", "y");
            assert_eq!(
                doc.render(),
                format!("<x name='good' junk=bad{sep}more='y' other2='w'/>"),
                "{xml:?}"
            );
            let xml = format!("<x junk=bad{sep}more=bad other2='w'/>");
            assert_eq!(
                xml_attr_names(&xml),
                vec!["junk", "more", "other2"],
                "{xml:?}"
            );
            let xml = format!("junk{sep}more='x' other2='w'");
            assert_eq!(xml_attr_names(&xml), vec!["more", "other2"], "{xml:?}");
            assert_eq!(find_attr(&xml, "more").as_deref(), Some("x"), "{xml:?}");
            let xml = format!("<x =other='v'{sep}junk=bad{sep}more='x' other2='w'/>");
            assert_eq!(
                xml_attr_names(&xml),
                vec!["=other", "junk", "more", "other2"],
                "{xml:?}"
            );
            let xml = format!("<x{sep}name='good'/>");
            assert_eq!(xml_attr_names(&xml), ["name"], "{xml:?}");
            assert_eq!(XmlDoc::parse(&xml).unwrap().render(), xml);
            let xml = format!("<b/{sep}>");
            assert_eq!(xml_attr_names(&xml), ["/"], "{xml:?}");
            assert_eq!(XmlDoc::parse(&xml).unwrap().render(), "<b/>");
            let xml = format!("<x junk=bad{sep}more=bad{sep}more2='x' other2='w'/>");
            assert_eq!(
                xml_attr_names(&xml),
                ["junk", "more", "more2", "other2"],
                "{xml:?}"
            );
            assert_eq!(find_attr(&xml, "more2").as_deref(), Some("x"), "{xml:?}");
            // Bounded recovery: hostile shapes OBS cannot
            // emit fail closed instead of recovering. A remainder
            // absorbed after a bare name with a dangling quoted
            // token, and a bare token before a malformed
            // assignment separated by Unicode whitespace, are
            // listed for the gate and refuse document parse, so
            // no edit can append a duplicate, promote the
            // remainder, or silently leave the bare token.
            let xml = format!("<x name 'junk' =junk{sep}more='x' other2='w'/>");
            assert_eq!(
                xml_attr_names(&xml),
                vec!["=junk", "more", "other2"],
                "{xml:?}"
            );
            assert_eq!(find_attr(&xml, "more"), None, "{xml:?}");
            assert!(XmlDoc::parse(&xml).is_err(), "{xml:?}");
            let xml = format!("<x name 'junk'=junk{sep}more='x' other2='w'/>");
            assert!(
                xml_attr_names(&xml).iter().any(|name| name == "more"),
                "{xml:?}"
            );
            assert!(XmlDoc::parse(&xml).is_err(), "{xml:?}");
            for xml in [
                format!("<x junk{sep}more=bad other2='w'/>"),
                format!("<x junk{sep}more other2='w'/>"),
                format!("<x junk{sep}junk2{sep}more=bad other2='w'/>"),
                format!("<x junk{sep}more={sep}'x' other2='w'/>"),
            ] {
                assert!(XmlDoc::parse(&xml).is_err(), "{xml:?}");
            }
            let xml = format!("name 'junk' =junk{sep}more='x' other2='w'");
            assert_eq!(
                xml_attr_names(&xml),
                vec!["=junk", "more", "other2"],
                "{xml:?}"
            );
            // A stray token before a trailing unquoted or
            // missing-value assignment is a recovered shape:
            // setting or removing that assignment edits it in
            // place, never panics on a span past the root-open
            // text.
            let xml = format!("<x 'q'{sep}other2=bad/>");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.remove_root_attr("other2");
            assert_eq!(doc.render(), "<x/>", "{xml:?}");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.set_root_attr("other2", "new");
            assert_eq!(doc.render(), "<x other2=\"new\"/>", "{xml:?}");
            let xml = format!("<x 'q'{sep}more='x' junk=/>");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.remove_root_attr("junk");
            assert_eq!(doc.render(), format!("<x 'q'{sep}more='x'/>"), "{xml:?}");
            // Removing or setting the first attribute of a
            // non-self-closing root must not leave a non-XML
            // separator directly after the element name: a
            // start tag does not separate there, so the render
            // would refuse to read back. The join space keeps
            // the following attribute readable.
            let xml = format!("<x name='good'{sep}other2='w'></x>");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), format!("<x {sep}other2='w'></x>"), "{xml:?}");
            assert_eq!(find_attr(&doc.render(), "other2").as_deref(), Some("w"));
            let xml = format!("<x junk=bad{sep}other2='w'></x>");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.set_root_attr("junk", "new");
            assert_eq!(
                doc.render(),
                format!("<x {sep}other2='w' junk=\"new\"></x>"),
                "{xml:?}"
            );
            assert_eq!(find_attr(&doc.render(), "other2").as_deref(), Some("w"));
            let xml = format!("<x other2=bad{sep}other2='w'></x>");
            let mut doc = XmlDoc::parse(&xml).unwrap();
            doc.set_root_attr("other2", "new");
            assert_eq!(
                doc.render(),
                format!("<x {sep}other2='new'></x>"),
                "{xml:?}"
            );
            assert_eq!(find_attr(&doc.render(), "other2").as_deref(), Some("new"));
        }
        let mut doc = XmlDoc::parse("<x 'q' other2=bad/>").unwrap();
        doc.remove_root_attr("other2");
        assert_eq!(doc.render(), "<x/>");
        let mut doc = XmlDoc::parse("<x 'q' other2=bad></x>").unwrap();
        doc.set_root_attr("other2", "new");
        assert_eq!(doc.render(), "<x other2=\"new\"></x>");
        for (xml, names) in [
            (
                "<x =other='v'=junk='x' other2='w'/>",
                vec!["=other", "=junk", "other2"],
            ),
            ("<x =a='v'=a='v' other2='w'/>", vec!["=a", "other2"]),
            (
                "<x name='good' =other='v'=junk='x' other2='w'/>",
                vec!["name", "=other", "=junk", "other2"],
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "junk"), None, "{xml:?}");
            assert_eq!(find_attr(xml, "a"), None, "{xml:?}");
        }
        let mut doc = XmlDoc::parse("<x =other='v'=junk='x' other2='w'/>").unwrap();
        doc.remove_root_attr("=other");
        assert_eq!(doc.render(), "<x =junk='x' other2='w'/>");
        let chain = format!("<x {}/>", "=a='v'".repeat(40));
        let mut doc = XmlDoc::parse(&chain).unwrap();
        doc.remove_root_attr("=a");
        assert_eq!(doc.render(), "<x/>");
        let mut doc = XmlDoc::parse("<package name='good' 'junk' other='v'/>").unwrap();
        doc.remove_root_attr("other");
        assert_eq!(doc.render(), "<package name='good'/>");
    }

    #[test]
    fn stray_runs_list_whole_and_neighbors_take_them_along() {
        // The stray-token rule is scope-complete: a quoted token
        // of any content (whitespace, `=`), punctuation, and any
        // consecutive mixture or order lists verbatim, the
        // following attribute stays readable, and removing
        // either neighbor takes the whole run along so nothing
        // stray survives unlisted and no removal corrupts the
        // tag. Setting the following attribute replaces it in
        // place instead of appending a duplicate beside an
        // unreadable original.
        for (xml, names) in [
            (
                "<package name='good' ' junk ' other='v'/>",
                vec!["name", "' junk '", "other"],
            ),
            (
                "<package name='good' \" junk \" other='v'/>",
                vec!["name", "\" junk \"", "other"],
            ),
            (
                "<package name='good' 'name=v' other='v'/>",
                vec!["name", "'name=v'", "other"],
            ),
            (
                "<package name='good' 'a=b c' other='v'/>",
                vec!["name", "'a=b c'", "other"],
            ),
            (
                "<package name='good' 'junk' = other='v'/>",
                vec!["name", "'junk'", "=", "other"],
            ),
            (
                "<package name='good' = 'junk' other='v'/>",
                vec!["name", "=", "'junk'", "other"],
            ),
            (
                "<package name='good' / = 'junk' other='v'/>",
                vec!["name", "/", "=", "'junk'", "other"],
            ),
            (
                "<package name='good' = = other='v'/>",
                vec!["name", "=", "other"],
            ),
            (
                "<package name='good' 'a b' = = / 'c=d' other='v'/>",
                vec!["name", "'a b'", "=", "/", "'c=d'", "other"],
            ),
            (
                "<package ' junk ' name='good' other='v'/>",
                vec!["' junk '", "name", "other"],
            ),
            (
                "<package name='good' other='v' ' junk '/>",
                vec!["name", "other", "' junk '"],
            ),
            (
                "<package name='good' 'a'='b' other='v'/>",
                vec!["name", "'a'", "=", "'b'", "other"],
            ),
            (
                "<package name='good' ='junk' other='v'/>",
                vec!["name", "=", "'junk'", "other"],
            ),
            (
                "<package name='good' 'junk'= other='v'/>",
                vec!["name", "'junk'", "=", "other"],
            ),
            (
                "<package name='good''junk' other='v'/>",
                vec!["name", "'junk'", "other"],
            ),
            (
                "<package name='good' 'junk'other='v'/>",
                vec!["name", "'junk'", "other"],
            ),
            (
                "<package name='good'\u{a0}' junk '\u{a0}other='v'/>",
                vec!["name", "' junk '", "other"],
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "name").as_deref(), Some("good"), "{xml:?}");
            assert_eq!(find_attr(xml, "other").as_deref(), Some("v"), "{xml:?}");
            // Removing a neighbor of the run takes the run
            // along; removing the far attribute leaves the run
            // listed beside the neighbor that remains.
            let leading = xml.contains("' junk ' name=");
            let trailing = xml.contains("other='v' ' junk '");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(
                doc.render(),
                if trailing {
                    "<package other='v' ' junk '/>"
                } else {
                    "<package other='v'/>"
                },
                "remove name from {xml:?}"
            );
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("other");
            assert_eq!(
                doc.render(),
                if leading {
                    "<package ' junk ' name='good'/>"
                } else {
                    "<package name='good'/>"
                },
                "remove other from {xml:?}"
            );
            // Setting the following attribute replaces it in
            // place; no duplicate is appended.
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("other", "ok");
            assert_eq!(doc.root_attr("other").as_deref(), Some("ok"), "{xml:?}");
            assert_eq!(
                doc.render().matches("other=").count(),
                1,
                "set other on {xml:?} renders {:?}",
                doc.render()
            );
        }
        // A quoted token naming the modeled attribute is not
        // that attribute, in either position, and removing the
        // modeled name never reaches inside it.
        let xml = "<package name='good' 'other=v'/>";
        assert_eq!(xml_attr_names(xml), vec!["name", "'other=v'"]);
        assert_eq!(find_attr(xml, "other"), None);
        let mut doc = XmlDoc::parse(xml).unwrap();
        doc.remove_root_attr("name");
        assert_eq!(doc.render(), "<package/>");
        // Bare attribute text agrees with the whole-tag form.
        for tag in [
            "name='good' ' junk ' other='v'",
            "name='good' 'name=v' other='v'",
            "name='good' 'junk' = other='v'",
            "name='good' = = other='v'",
            "name='good' / = 'junk' other='v'",
        ] {
            assert_eq!(find_attr(tag, "other").as_deref(), Some("v"), "{tag:?}");
            assert!(
                xml_attr_names(tag).len() > 2,
                "stray listed in {tag:?}: {:?}",
                xml_attr_names(tag)
            );
        }
        // A stray run after a malformed or slash-prefixed
        // occurrence still lists, and a dangling quoted token
        // with whitespace is taken whole by its occurrence's
        // removal instead of corrupting the tag.
        for (xml, names, removed) in [
            (
                "<package name=bad other='v' ' junk ' x='1'/>",
                vec!["name", "other", "' junk '", "x"],
                "<package other='v' ' junk ' x='1'/>",
            ),
            (
                "<package /name='r' ' junk ' other='v'/>",
                vec!["/name", "' junk '", "other"],
                "<package /name='r' ' junk ' other='v'/>",
            ),
            (
                "<package name=bad ' junk ' other='v'/>",
                vec!["name", "other"],
                "<package other='v'/>",
            ),
            (
                "<package name ' junk ' other='v'/>",
                vec!["other"],
                "<package other='v'/>",
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), removed, "remove name from {xml:?}");
        }
    }

    #[test]
    fn quoted_equals_token_abutting_garbage_resyncs() {
        // A quoted token whose content ends in `=` with garbage
        // abutting its closing quote (`"a="junk`) shifts the
        // library iterator's quote pairing: the token went
        // unlisted, the following attribute was lost, and setting
        // it appended a duplicate beside the unreadable original.
        // The spaced (`"a=" junk`) and abutting-assignment
        // (`"a="other='v'`) forms already segmented; the abutting
        // garbage form segments the same way, in stray position,
        // dangling off a bare or malformed occurrence, and as an
        // assignment value. The following attribute stays
        // readable, the token lists verbatim or dangles off its
        // occurrence, and no set appends a duplicate.
        for (xml, names) in [
            (
                "<package name='good' \"a=\"junk other='v'/>",
                vec!["name", "\"a=\"junk", "other"],
            ),
            (
                "<package \"a=\"junk name='good' other='v'/>",
                vec!["\"a=\"junk", "name", "other"],
            ),
            (
                "<package name='good' \"name=\"junk other='v'/>",
                vec!["name", "\"name=\"junk", "other"],
            ),
            (
                "<package name='good' \"a b=\"junk other='v'/>",
                vec!["name", "\"a b=\"junk", "other"],
            ),
            (
                "<package name='good' 'a='junk other='v'/>",
                vec!["name", "'a='junk", "other"],
            ),
            (
                "<package name='good' 'a b='junk other='v'/>",
                vec!["name", "'a b='junk", "other"],
            ),
            (
                "<package name='good' \"=\"junk other='v'/>",
                vec!["name", "\"=\"junk", "other"],
            ),
            (
                "<package name='good' \"a>=\"junk other='v'/>",
                vec!["name", "\"a>=\"junk", "other"],
            ),
            (
                "<package name='good' = \"a=\"junk other='v'/>",
                vec!["name", "=", "\"a=\"junk", "other"],
            ),
            (
                "<package name='good' \"a=\"junk = other='v'/>",
                vec!["name", "\"a=\"junk", "=", "other"],
            ),
            (
                "<package name='good' 's' \"a=\"junk other='v'/>",
                vec!["name", "'s'", "\"a=\"junk", "other"],
            ),
            (
                "<package name='good' \"a=\"junk 's' other='v'/>",
                vec!["name", "\"a=\"junk", "'s'", "other"],
            ),
            (
                "<package name='good'\u{a0}\"a=\"junk\u{a0}other='v'/>",
                vec!["name", "\"a=\"junk", "other"],
            ),
            (
                "<package name='good' \"a=\"junk/ other='v'/>",
                vec!["name", "\"a=\"junk", "/", "other"],
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "name").as_deref(), Some("good"), "{xml:?}");
            assert_eq!(find_attr(xml, "other").as_deref(), Some("v"), "{xml:?}");
            // Removing either neighbor of the run takes the whole
            // run along; setting the following attribute replaces
            // it in place instead of appending a duplicate.
            let leading = xml.starts_with("<package \"a=");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), "<package other='v'/>", "remove name {xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("other");
            assert_eq!(
                doc.render(),
                if leading {
                    "<package \"a=\"junk name='good'/>"
                } else {
                    "<package name='good'/>"
                },
                "remove other {xml:?}"
            );
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("other", "ok");
            assert_eq!(doc.root_attr("other").as_deref(), Some("ok"), "{xml:?}");
            assert_eq!(
                doc.render().matches("other=").count(),
                1,
                "set other {xml:?} renders {:?}",
                doc.render()
            );
        }
        // Trailing and bare-text forms agree.
        let xml = "<package name='good' \"a=\"junk/>";
        assert_eq!(xml_attr_names(xml), vec!["name", "\"a=\"junk"]);
        let mut doc = XmlDoc::parse(xml).unwrap();
        doc.remove_root_attr("name");
        assert_eq!(doc.render(), "<package/>");
        assert_eq!(
            xml_attr_names("name='good' \"a=\"junk other='v'"),
            vec!["name", "\"a=\"junk", "other"]
        );
        assert_eq!(
            find_attr("name='good' \"a=\"junk other='v'", "other").as_deref(),
            Some("v")
        );
        // A slash-prefixed assignment after the garbage stays the
        // malformed occurrence it already was, listed verbatim.
        assert_eq!(
            xml_attr_names("<package name='good' \"a=\"junk/other='v'/>"),
            vec!["name", "\"a=\"junk", "/other"]
        );
        // Dangling off a bare or malformed occurrence the token
        // is not listed separately, spaced or abutting, but the
        // following attribute stays readable and setting it does
        // not duplicate it.
        for (xml, names, removed_name) in [
            (
                "<package name \"a=\"junk other='v'/>",
                vec!["other"],
                "<package other='v'/>",
            ),
            (
                "<package name \"a=\" junk other='v'/>",
                vec!["other"],
                "<package junk other='v'/>",
            ),
            (
                "<package name 'a=' other='v'/>",
                vec!["other"],
                "<package other='v'/>",
            ),
            (
                "<package name=bad \"a=\"junk other='v'/>",
                vec!["name", "other"],
                "<package other='v'/>",
            ),
            (
                "<package name=bad \"a=\" junk other='v'/>",
                vec!["name", "other"],
                "<package junk other='v'/>",
            ),
            (
                "<package name=bad =\"a=\"junk other='v'/>",
                vec!["name", "other"],
                "<package other='v'/>",
            ),
            (
                "<package name=bad \"a=\"junk 's' other='v'/>",
                vec!["name", "other"],
                "<package other='v'/>",
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "other").as_deref(), Some("v"), "{xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), removed_name, "remove name {xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("other", "ok");
            assert_eq!(
                doc.render().matches("other=").count(),
                1,
                "set other {xml:?} renders {:?}",
                doc.render()
            );
        }
        // A stray token after a dangling hostile token still
        // lists, and removing the bare occurrence takes it along.
        let xml = "<package name \"a=\" 's' other='v'/>";
        assert_eq!(xml_attr_names(xml), vec!["'s'", "other"]);
        let mut doc = XmlDoc::parse(xml).unwrap();
        doc.remove_root_attr("name");
        assert_eq!(doc.render(), "<package other='v'/>");
        let mut doc = XmlDoc::parse(xml).unwrap();
        doc.remove_root_attr("other");
        assert_eq!(doc.render(), "<package name \"a=\"/>");
        // As an assignment value the occurrence is malformed, as
        // the crossing rule already judged it, but the scan
        // resyncs after the garbage instead of losing the
        // following attribute.
        for xml in [
            "<package name=\"a=\"junk other='v'/>",
            "<package name='a='junk other='v'/>",
            "<package name='a>'junk other='v'/>",
            "<package name='a>b=c'junk other='v'/>",
            "<package name='a='=junk other='v'/>",
        ] {
            assert_eq!(xml_attr_names(xml), vec!["name", "other"], "{xml:?}");
            assert_eq!(find_attr(xml, "name"), None, "{xml:?}");
            assert_eq!(find_attr(xml, "other").as_deref(), Some("v"), "{xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), "<package other='v'/>", "remove name {xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("other", "ok");
            assert_eq!(
                doc.render().matches("other=").count(),
                1,
                "set other {xml:?} renders {:?}",
                doc.render()
            );
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("name", "ok");
            assert_eq!(doc.render(), "<package other='v' name=\"ok\"/>", "{xml:?}");
        }
    }

    #[test]
    fn garbage_with_equals_quote_or_assignment_tail_resyncs() {
        // Garbage abutting a quoted token that itself carries a
        // `="` sequence (`"a="junk"b="junk`), an `=assignment`
        // tail (`"a="=other='v'`, `"a="junk=other='v'`), or an
        // in-word quote before `=` (`name=bad'a='junk`) shifted
        // the quote pairing the same way as `"a="junk`: the
        // following attribute was lost and setting it appended a
        // duplicate. The garbage token ends before the following
        // assignment, in stray position, dangling off a bare or
        // malformed occurrence, and as an assignment value.
        for (xml, names) in [
            (
                "<package name='good' \"a=\"junk\"b=\"junk other='v'/>",
                vec!["name", "\"a=\"junk\"b=\"junk", "other"],
            ),
            (
                "<package name='good' 'a='junk'b='junk other='v'/>",
                vec!["name", "'a='junk'b='junk", "other"],
            ),
            (
                "<package name='good' \"a=\"=other='v'/>",
                vec!["name", "\"a=\"=", "other"],
            ),
            (
                "<package name='good' 'a>'=other='v'/>",
                vec!["name", "'a>'=", "other"],
            ),
            (
                "<package name='good' \"a=\"junk=other='v'/>",
                vec!["name", "\"a=\"junk=", "other"],
            ),
            (
                "<package name='good' \"a=\"junk==other='v'/>",
                vec!["name", "\"a=\"junk==", "other"],
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "name").as_deref(), Some("good"), "{xml:?}");
            assert_eq!(find_attr(xml, "other").as_deref(), Some("v"), "{xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), "<package other='v'/>", "remove name {xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("other");
            assert_eq!(
                doc.render(),
                "<package name='good'/>",
                "remove other {xml:?}"
            );
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("other", "ok");
            assert_eq!(doc.root_attr("other").as_deref(), Some("ok"), "{xml:?}");
            assert_eq!(
                doc.render().matches("other=").count(),
                1,
                "set other {xml:?} renders {:?}",
                doc.render()
            );
        }
        for (xml, names) in [
            (
                "<package name \"a=\"junk\"b=\"junk other='v'/>",
                vec!["other"],
            ),
            (
                "<package name=bad \"a=\"junk\"b=\"junk other='v'/>",
                vec!["name", "other"],
            ),
            (
                "<package name=\"a=\"junk\"b=\"junk other='v'/>",
                vec!["name", "other"],
            ),
            ("<package name='a='=other='v'/>", vec!["name", "other"]),
            ("<package name='a>'=other='v'/>", vec!["name", "other"]),
            (
                "<package name=bad \"a=\"=other='v'/>",
                vec!["name", "other"],
            ),
            ("<package name \"a=\"=other='v'/>", vec!["other"]),
            ("<package name 'junk'=other='v'/>", vec!["other"]),
            (
                "<package name=bad 'junk'=other='v'/>",
                vec!["name", "other"],
            ),
            (
                "<package name 'junk'junk\"b=\"junk other='v'/>",
                vec!["other"],
            ),
            (
                "<package name=bad 'junk'junk\"b=\"junk other='v'/>",
                vec!["name", "other"],
            ),
            ("<package name='a='junk=other='v'/>", vec!["name", "other"]),
            (
                "<package name=bad \"a=\"junk=other='v'/>",
                vec!["name", "other"],
            ),
            (
                "<package name=bad'a='junk other='v'/>",
                vec!["name", "other"],
            ),
            ("<package name=bad'a=' other='v'/>", vec!["name", "other"]),
            (
                "<package name=bad'a='junk=other='v'/>",
                vec!["name", "other"],
            ),
            ("<package name=bad=other='v'/>", vec!["name", "other"]),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "other").as_deref(), Some("v"), "{xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), "<package other='v'/>", "remove name {xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("other", "ok");
            assert_eq!(doc.root_attr("other").as_deref(), Some("ok"), "{xml:?}");
            assert_eq!(
                doc.render().matches("other=").count(),
                1,
                "set other {xml:?} renders {:?}",
                doc.render()
            );
        }
        // An `=assignment` abutting a well-formed value is the
        // stray `=` plus the following attribute, never a
        // malformed `=other` occurrence swallowing it.
        for (xml, names) in [
            (
                "<package name='good'=other='v'/>",
                vec!["name", "=", "other"],
            ),
            (
                "<package name='good'==other='v'/>",
                vec!["name", "==", "other"],
            ),
        ] {
            assert_eq!(xml_attr_names(xml), names, "{xml:?}");
            assert_eq!(find_attr(xml, "name").as_deref(), Some("good"), "{xml:?}");
            assert_eq!(find_attr(xml, "other").as_deref(), Some("v"), "{xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), "<package other='v'/>", "remove name {xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("other");
            assert_eq!(
                doc.render(),
                "<package name='good'/>",
                "remove other {xml:?}"
            );
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("other", "ok");
            assert_eq!(
                doc.render().matches("other=").count(),
                1,
                "set other {xml:?} renders {:?}",
                doc.render()
            );
        }
        // Bare attribute text agrees.
        assert_eq!(
            xml_attr_names("name=bad'a='junk other='v'"),
            vec!["name", "other"]
        );
        assert_eq!(xml_attr_names("name='a='=other='v'"), vec!["name", "other"]);
    }

    #[test]
    fn crossing_lt_value_with_garbage_resyncs() {
        // An assignment value carrying `<` with garbage abutting
        // its closing quote resyncs like the `>` and ends-in-`=`
        // forms when the `<` starts no construct in the value:
        // the document parses, the following attribute is this
        // tag's own, and setting it must not append a duplicate.
        // A value carrying a construct start (`<y b=`, `</b>`,
        // `<b/>`, `<b c`) still ends the scan, so a following
        // construct's attributes never leak as this tag's.
        for xml in [
            "<package name='a<b'junk other='v'/>",
            "<package name='a<'junk other='v'/>",
            "<package name=\"a<b\"junk other='v'/>",
            "<package name='a < b'junk other='v'/>",
            "<package name='a<b='junk other='v'/>",
            "<package name='a<b'=other='v'/>",
            "<package name='a<b'junk=other='v'/>",
            "<package name='a<b'junk\"b=\"junk other='v'/>",
        ] {
            assert_eq!(xml_attr_names(xml), vec!["name", "other"], "{xml:?}");
            assert_eq!(find_attr(xml, "name"), None, "{xml:?}");
            assert_eq!(find_attr(xml, "other").as_deref(), Some("v"), "{xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.remove_root_attr("name");
            assert_eq!(doc.render(), "<package other='v'/>", "remove name {xml:?}");
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("other", "ok");
            assert_eq!(
                doc.render().matches("other=").count(),
                1,
                "set other {xml:?} renders {:?}",
                doc.render()
            );
            let mut doc = XmlDoc::parse(xml).unwrap();
            doc.set_root_attr("name", "ok");
            assert_eq!(doc.render(), "<package other='v' name=\"ok\"/>", "{xml:?}");
        }
        assert_eq!(
            xml_attr_names("name='a<b'junk other='v'"),
            vec!["name", "other"]
        );
        for xml in [
            "<package name='a</b>'junk other='v'/>",
            "<package name='a<b/>'junk other='v'/>",
            "<package name='a<b c'junk other='v'/>",
            "<package name='a <y b='junk other='v'/>",
        ] {
            assert_eq!(xml_attr_names(xml), vec!["name"], "{xml:?}");
            assert_eq!(find_attr(xml, "other"), None, "{xml:?}");
        }
    }

    #[test]
    fn parse_rejects_doctype_nested_inside_a_child() {
        // A declaration or DOCTYPE at any depth inside the root
        // refuses, matching the direct-child rule and the append
        // path; one hidden in a comment or CDATA is opaque text.
        for xml in [
            "<package><child><!DOCTYPE foo></child></package>",
            "<package><a><b><?xml version=\"1.0\"?></b></a></package>",
            "<package><a><b><!DOCTYPE foo></b></a></package>",
        ] {
            assert!(XmlDoc::parse(xml).is_err(), "{xml:?}");
        }
        let mut doc = XmlDoc::parse("<package/>").unwrap();
        assert!(doc.append_element("<child><!DOCTYPE foo></child>").is_err());
        for xml in [
            "<package><child><!-- <!DOCTYPE foo> --></child></package>",
            "<package><child><![CDATA[<!DOCTYPE foo>]]></child></package>",
        ] {
            assert_eq!(XmlDoc::parse(xml).unwrap().render(), xml, "{xml:?}");
        }
    }

    #[test]
    fn xml_has_markup_apostrophe_and_doctype_subset() {
        // An apostrophe in an unquoted value does not open a quote
        // that hides a marker, and a marker inside a DOCTYPE
        // internal subset counts.
        assert!(xml_has_markup("<x a=don't <!-- --> >", "<!--"));
        assert!(xml_has_markup("<x a='v' b=don't <?pi?> >", "<?"));
        assert!(xml_has_markup("<!DOCTYPE x [ <!-- --> ]>", "<!--"));
        assert!(xml_has_markup("<!DOCTYPE x [ <?pi?> ]>", "<?"));
        // Inside a quoted value the marker stays literal.
        assert!(!xml_has_markup("<x a='<!--'/>", "<!--"));
        assert!(!xml_has_markup("<x a=\"<?\"/>", "<?"));
    }

    #[test]
    fn markup_construct_never_drops_the_element_after_it() {
        // A terminated `<!...>` construct that is neither a
        // comment, a CDATA section, nor a DOCTYPE is opaque
        // markup: the searches skip it whole and find the element
        // after it, instead of returning a silently empty or
        // partial list. A bracketed section hides its content the
        // way a CDATA section does.
        for inner in [
            "<!FOO bar><b>x</b>",
            "<!ENTITY x \"y\"><b>x</b>",
            "<!ELEMENT b ANY><b>x</b>",
            "<!ATTLIST b a CDATA \"v\"><b>x</b>",
            "<!NOTATION n SYSTEM \"x\"><b>x</b>",
            "<!x><b>x</b>",
            "<![INCLUDE[<b>hidden</b>]]><b>x</b>",
            "<![IGNORE[<b>hidden</b>]]><b>x</b>",
            "<!FOO [ <b> ]><b>x</b>",
            "<![C9D7TA[z]]><b>x</b>",
            "<b>first</b><!FOO bar><b>x</b>",
        ] {
            let found = xml_elements(inner, "b").unwrap();
            assert_eq!(found.last().copied(), Some("<b>x</b>"), "{inner:?}");
            let children = xml_child_elements(inner, "b").unwrap();
            assert_eq!(children.last().copied(), Some("<b>x</b>"), "{inner:?}");
            // The gate preserves markup, rejecting only a modeled
            // tag hidden inside it.
            assert!(
                xml_reject_stray_text(inner, "package", "probe").is_ok(),
                "{inner:?}"
            );
        }
        assert!(
            xml_reject_stray_text("<![INCLUDE[<title>hidden</title>]]>", "package", "probe")
                .is_err()
        );
        // A declaration or DOCTYPE is stricter: the gate refuses
        // it as markup, and the document parser refuses markup as
        // a direct child while preserving it nested in a child.
        assert!(xml_reject_stray_text("<!DOCTYPE x><b>x</b>", "package", "probe").is_err());
        let err = XmlDoc::parse("<package><!FOO bar><b>x</b></package>").unwrap_err();
        assert!(
            err.context.contains("markup inside the root element"),
            "{}",
            err.context
        );
        let xml = "<package><title><!FOO bar></title></package>";
        assert_eq!(XmlDoc::parse(xml).unwrap().render(), xml);
        // An unterminated comment, CDATA section, or instruction
        // is opaque to the end of the input: the element it hides
        // is inside it, and the elements before it are complete.
        for inner in [
            "<b>first</b><!-- never closed <b>x</b>",
            "<b>first</b><![CDATA[never closed <b>x</b>",
            "<b>first</b><?pi never closed <b>x</b>",
        ] {
            assert_eq!(
                xml_elements(inner, "b").unwrap(),
                vec!["<b>first</b>"],
                "{inner:?}"
            );
        }
    }

    #[test]
    fn bare_lt_fragments_in_element_text_parse_verbatim() {
        // A `_service` parameter or title carrying a bare-`<`
        // fragment is character data the raw span preserves,
        // including close-tag-like and markup-like fragments with
        // no terminator of their own.
        for title in [
            "a </ b",
            "</b",
            "</b ",
            "<!x>",
            "<!-",
            "<![",
            "<![CDATA",
            "< b",
            "<3",
            "<= b",
            "a </b junk> c",
        ] {
            let xml = format!("<package><title>{title}</title></package>");
            assert_eq!(XmlDoc::parse(&xml).unwrap().render(), xml, "{title:?}");
        }
        // A close tag's name is its first name token: junk after
        // it closes the element in both searches, instead of the
        // element never closing.
        for inner in [
            "<b>x</b junk><b>y</b>",
            "<b>x</b x=\"1\"><b>y</b>",
            "<b>x</b\u{c}><b>y</b>",
        ] {
            assert_eq!(xml_elements(inner, "b").unwrap().len(), 2, "{inner:?}");
            assert_eq!(
                xml_child_elements(inner, "b").unwrap().len(),
                2,
                "{inner:?}"
            );
        }
        assert_eq!(
            xml_elements("</ b><b>x</b>", "b").unwrap(),
            vec!["<b>x</b>"]
        );
    }

    #[test]
    fn malformed_empty_element_shapes_follow_one_rule() {
        // A tag whose last unquoted token is a slash is an empty
        // element however the slash is spaced or repeated: no
        // shape errors while its sibling silently vanishes.
        for inner in ["<b / ><b>x</b>", "<b//><b>x</b>", "<b x=\"1\" / ><b>x</b>"] {
            assert_eq!(xml_elements(inner, "b").unwrap().len(), 2, "{inner:?}");
            assert_eq!(
                xml_child_elements(inner, "b").unwrap().len(),
                2,
                "{inner:?}"
            );
        }
        // A slash abutting the name is a stray token after it,
        // not part of the name.
        assert_eq!(
            xml_elements("<b/ x=\"1\">y</b>", "b").unwrap(),
            vec!["<b/ x=\"1\">y</b>"]
        );
        // A spaced-slash root is self-closing and renders clean.
        let mut doc = XmlDoc::parse("<package name=\"x\" / >").unwrap();
        assert_eq!(doc.render(), "<package name=\"x\"/>");
        doc.set_root_attr("name", "y");
        assert_eq!(doc.render(), "<package name=\"y\"/>");
    }

    #[test]
    fn xml_unescape_resumes_after_an_unterminated_entity() {
        // The unterminated entity is kept verbatim up to the `;`
        // it consumed; references after it still decode.
        assert_eq!(xml_unescape("&foo&#65; &#66;"), "&foo&#65; B");
        assert_eq!(xml_unescape("&ampb&#65;c&#x41;"), "&ampb&#65;cA");
        assert_eq!(xml_unescape("&foo; &#65;"), "&foo; A");
        // Non-standard reference spellings stay verbatim,
        // deliberately stricter than the former decoder: NUL is
        // not an XML character, and a signed number is not a
        // character reference.
        assert_eq!(xml_unescape("&#0;"), "&#0;");
        assert_eq!(xml_unescape("&#+65;"), "&#+65;");
        assert_eq!(xml_unescape("&#x+41;"), "&#x+41;");
        // A carriage return escapes as a reference, the spelling
        // that round-trips instead of normalizing to LF.
        assert_eq!(xml_escape("a\rb"), "a&#13;b");
        assert_eq!(xml_unescape(&xml_escape("a\rb")), "a\rb");
    }

    #[test]
    fn find_attr_reads_past_a_construct_inside_the_tag() {
        // A construct inside a tag is listed for the gate and its
        // content is never read, but attributes after it are the
        // tag's own and still read.
        for (tag, listed) in [
            ("<package name=\"x\" <!-- c --> project=\"p\"/>", "<!--"),
            ("<package name=\"x\" <?pi?> project=\"p\"/>", "<?"),
            (
                "<package name=\"x\" <![CDATA[z]]> project=\"p\"/>",
                "<![CDATA[",
            ),
            ("<package name=\"x\" <!FOO bar> project=\"p\"/>", "<!FOO"),
            ("<package name=\"x\" < project=\"p\"/>", "<"),
            ("name=\"x\" <!-- c --> project=\"p\"", "<!--"),
        ] {
            assert_eq!(find_attr(tag, "project").as_deref(), Some("p"), "{tag:?}");
            assert_eq!(
                xml_attr_names(tag),
                vec![
                    "name".to_string(),
                    listed.to_string(),
                    "project".to_string()
                ],
                "{tag:?}"
            );
        }
        // An attribute inside the construct is not the tag's, and
        // neither is one in a child element or after the close.
        assert_eq!(
            find_attr(
                "<package name=\"x\" <!-- project='evil' --> project=\"p\"/>",
                "project"
            )
            .as_deref(),
            Some("p")
        );
        assert_eq!(
            find_attr("<package name=\"x\" <b project=\"p\"/>", "project"),
            None
        );
        assert_eq!(
            xml_attr_names("<package name=\"x\" <b project=\"p\"/>"),
            vec!["name".to_string(), "<b".to_string()]
        );
        assert_eq!(
            find_attr("<package name=\"x\"/><!-- c --> project=\"p\"", "project"),
            None
        );
        assert_eq!(
            xml_attr_names("<package name=\"x\"/><!-- c --> project=\"p\""),
            vec!["name".to_string()]
        );
    }

    #[test]
    fn garbage_before_a_construct_still_segments_at_it() {
        // The two recoveries compose: garbage carrying a `="`
        // sequence or an in-word quote before `=` resyncs, and a
        // construct after that garbage still segments the tag —
        // listed for the gate, its content never read, and the
        // attributes after it still the tag's own. Judging the
        // garbage's later quotes by the preceding `=` alone hid
        // the construct and lost the following attribute, and a
        // bare `<` after garbage read as part of the tag instead
        // of the boundary it is without the garbage.
        for (tag, listed) in [
            (
                "<package name='good' \"a=\"junk\"b=\"junk <!-- project='evil' --> other='v'/>",
                "<!--",
            ),
            (
                "<package name='good' \"a=\"junk <?pi project='evil'?> other='v'/>",
                "<?",
            ),
            (
                "<package name='good' \"a=\"junk <![CDATA[project='evil']]> other='v'/>",
                "<![CDATA[",
            ),
            (
                "<package name='good' \"a=\"junk <!FOO project='evil'> other='v'/>",
                "<!FOO",
            ),
            ("<package name='good' \"a=\"junk < other='v'/>", "<"),
            ("<package name=bad'a='junk <!-- c --> other='v'/>", "<!--"),
            ("name='good' \"a=\"junk <!-- c --> other='v'", "<!--"),
        ] {
            assert_eq!(find_attr(tag, "other").as_deref(), Some("v"), "{tag:?}");
            assert_eq!(find_attr(tag, "project"), None, "{tag:?}");
            assert!(
                xml_attr_names(tag).iter().any(|name| name == listed),
                "{tag:?}: {:?}",
                xml_attr_names(tag)
            );
        }
        // A child element after garbage ends the tag's attributes
        // the same way: its attributes never leak, and neither do
        // the ones after it.
        let tag = "<package name='good' \"a=\"junk <b other='evil'/> project='p'/>";
        assert_eq!(find_attr(tag, "other"), None, "{tag:?}");
        assert_eq!(find_attr(tag, "project"), None, "{tag:?}");
        assert!(
            xml_attr_names(tag).iter().any(|name| name == "<b"),
            "{tag:?}"
        );
        // The marker scan shares the rule: a comment after
        // garbage counts, one inside a quoted section — value or
        // stray token — is quoted text.
        assert!(xml_has_markup(
            "<package \"a=\"junk <!-- c --> other='v'/>",
            "<!--"
        ));
        assert!(!xml_has_markup(
            "<package name='<!-- c -->' other='v'/>",
            "<!--"
        ));
        assert!(!xml_has_markup("<package '<!-- c -->' other='v'/>", "<!--"));
        // A stray quoted token is one token however its content
        // reads: a `<` inside it starts no construct, and the
        // attribute after it still reads.
        for (tag, names) in [
            (
                "<package 'a <b> c' other='v'/>",
                vec!["'a <b> c'".to_string(), "other".to_string()],
            ),
            (
                "<package /'a <b> c' other='v'/>",
                vec![
                    "/".to_string(),
                    "'a <b> c'".to_string(),
                    "other".to_string(),
                ],
            ),
        ] {
            assert_eq!(xml_attr_names(tag), names, "{tag:?}");
            assert_eq!(find_attr(tag, "other").as_deref(), Some("v"), "{tag:?}");
        }
    }

    #[test]
    fn scan_tag_and_element_end_refuse_non_element_starts() {
        // The contract: `start` is at a construct. Text, a bare
        // `<`, and an invalid tag refuse instead of scanning to a
        // later `>`; markup scans whole.
        for s in ["name=\"a>b\">", "a>", "/>", "< b>", ""] {
            assert_eq!(scan_tag(s, 0), None, "{s:?}");
            assert_eq!(
                xml_element_span(s, 0, "b").map(|(_, end)| end),
                None,
                "{s:?}"
            );
        }
        assert_eq!(scan_tag("<!FOO bar>", 0), Some((10, false)));
        assert_eq!(scan_tag("<b / >", 0), Some((6, true)));
        assert_eq!(scan_tag("<b//>", 0), Some((5, true)));
        for s in ["<!--c-->", "<![CDATA[z]]>", "<!FOO bar>", "<?pi?>", "</b>"] {
            assert_eq!(
                xml_element_span(s, 0, "b").map(|(_, end)| end),
                None,
                "{s:?}"
            );
        }
        // `find_tag_end` reads the same tag in all three forms
        // its callers pass: whole tag, name plus attributes, and
        // attribute text after the name.
        assert_eq!(find_tag_end("<service name=\"x\">rest"), Some(17));
        assert_eq!(find_tag_end("service name=\"x\">rest"), Some(16));
        assert_eq!(find_tag_end(" name=\"x\">rest"), Some(9));
        assert_eq!(find_tag_end(" name=\"x\" <b>"), None);
        // A quoted `>` does not end the tag, in every form; a
        // close tag reads the same way; an invalid name or a
        // construct inside the tag refuses.
        assert_eq!(find_tag_end("<service name=\"a>b\">rest"), Some(19));
        assert_eq!(find_tag_end("service name=\"a>b\">rest"), Some(18));
        assert_eq!(find_tag_end(" name=\"a>b\">rest"), Some(11));
        assert_eq!(find_tag_end("</service>rest"), Some(9));
        assert_eq!(find_tag_end("</service junk>rest"), Some(14));
        // A non-XML-whitespace name boundary refuses in a
        // non-empty tag, as `scan_tag` judges it; the
        // empty-element form with a spaced slash still reads.
        assert_eq!(find_tag_end("<b\u{c}>"), None);
        assert_eq!(find_tag_end("b\u{c}>"), None);
        assert_eq!(find_tag_end("\u{a0}name=\"x\">"), None);
        assert_eq!(find_tag_end("<b\u{c}/>"), Some(4));
        assert_eq!(find_tag_end("<b\u{c} / >"), Some(6));
        for s in [
            "<7devel>",
            "<build?>",
            "<b=x>",
            "<!-- c -->",
            "<?pi?>",
            "<>",
            "</>",
            "7devel>",
            "",
            " name=\"unterminated>rest",
        ] {
            assert_eq!(find_tag_end(s), None, "{s:?}");
        }
        // The scan borrows its input: a tag at the head of a
        // long tail of small elements ends at its own `>`, and
        // every element in the tail reads the same way, with no
        // per-element copy of what remains.
        let doc = format!("<collection>{}</collection>", "<entry/>".repeat(20_000));
        let mut rest = doc.as_str();
        let mut count = 0;
        while let Some(at) = rest.find("<entry") {
            let end = find_tag_end(&rest[at..]).unwrap();
            assert_eq!(&rest[at..at + end + 1], "<entry/>");
            rest = &rest[at + end + 1..];
            count += 1;
        }
        assert_eq!(count, 20_000);
    }

    #[test]
    fn parse_errors_name_the_construct_that_failed() {
        for (xml, named) in [
            (
                "<package><!-- never closed</package>",
                "unterminated comment",
            ),
            (
                "<package><![CDATA[never closed</package>",
                "unterminated CDATA section",
            ),
            (
                "<package><?pi never closed</package>",
                "unterminated processing instruction",
            ),
            ("<!FOO bar><package/>", "no root element"),
        ] {
            let err = XmlDoc::parse(xml).unwrap_err();
            assert!(err.context.contains(named), "{xml:?}: {}", err.context);
        }
    }

    #[test]
    fn large_bare_lt_and_malformed_attr_scans_stay_linear() {
        // Correctness at a scale the quadratic scans made
        // multi-second: a title full of bare `<`, a tag full of
        // malformed attributes, and a long attribute list.
        let xml = format!("<package><title>{}</title></package>", "< ".repeat(50_000));
        assert_eq!(XmlDoc::parse(&xml).unwrap().render(), xml);
        let xml = format!("<package><title>{}</title></package>", "<b ".repeat(20_000));
        assert_eq!(XmlDoc::parse(&xml).unwrap().render(), xml);
        let tag = format!("<package {}name=\"last\">", "x= ".repeat(20_000));
        assert_eq!(find_attr(&tag, "name").as_deref(), Some("last"));
        assert_eq!(find_attr(&tag, "absent"), None);
        let mut tag = String::from("<package ");
        for index in 0..8_000 {
            tag.push_str(&format!("a{index}=\"v\" "));
        }
        tag.push('>');
        assert_eq!(find_attr(&tag, "absent"), None);
        assert_eq!(xml_attr_names(&tag).len(), 8_000);
    }

    #[test]
    fn non_ascii_name_suffix_never_truncates_to_the_ascii_prefix() {
        // A name token abutting a non-ASCII character is a longer,
        // invalid name, never the ASCII prefix element: the empty
        // and close-tag shapes judge exactly as the non-empty
        // shape always did.
        for inner in [
            "<title\u{e9}/>",
            "<title\u{e9} project=\"x\"/>",
            "<title\u{e9} / >",
            "<title\u{e9}>x</title\u{e9}>",
        ] {
            assert_eq!(
                xml_elements(inner, "title").unwrap(),
                Vec::<&str>::new(),
                "{inner:?}"
            );
            assert!(xml_child_elements(inner, "title").is_err(), "{inner:?}");
            assert!(
                xml_reject_stray_text(inner, "package", "probe").is_err(),
                "{inner:?}"
            );
        }
        // The element after an invalid longer name is still found.
        assert_eq!(
            xml_elements("<title\u{e9}/><title>x</title>", "title").unwrap(),
            vec!["<title>x</title>"]
        );
        assert_eq!(
            xml_elements(
                "<devel\u{e9} project=\"x\"/><devel project=\"p\"/>",
                "devel"
            )
            .unwrap(),
            vec!["<devel project=\"p\"/>"]
        );
        // A modeled element is never misidentified, removed, or
        // rendered under the truncated name.
        assert!(XmlDoc::parse("<p\u{e4}ckage/>").is_err());
        assert!(XmlDoc::parse("<p\u{e4}ckage></p\u{e4}ckage>").is_err());
        assert!(
            XmlDoc::parse("<package><title\u{e9}/><devel\u{e9} project=\"x\"/></package>").is_err()
        );
        let mut doc = XmlDoc::parse("<package/>").unwrap();
        assert!(doc.append_element("<title\u{e9}/>").is_err());
        assert_eq!(doc.render(), "<package/>");
        // A close tag with a longer invalid name closes nothing.
        assert!(xml_elements("<p>x</p\u{e4}cke>", "p").is_err());
        assert!(XmlDoc::parse("<package>x</package\u{e9}>").is_err());
        let xml = "<package><title>x</title\u{e9}>y</title></package>";
        assert_eq!(XmlDoc::parse(xml).unwrap().render(), xml);
        assert_eq!(
            xml_elements("<title>x</title\u{e9}>y</title>", "title").unwrap(),
            vec!["<title>x</title\u{e9}>y</title>"]
        );
        // An unterminated longer name names no searched element.
        assert_eq!(
            xml_elements("<title\u{e9}", "title").unwrap(),
            Vec::<&str>::new()
        );
        // The gate's hidden-tag check and the attribute boundary
        // read the whole invalid name, never the modeled prefix.
        assert!(xml_reject_stray_text("<!-- <title\u{e9}/> -->", "package", "probe").is_ok());
        let tag = "<package <title\u{e9} project=\"p\"/> other=\"v\">";
        assert_eq!(find_attr(tag, "project"), None, "{tag:?}");
        assert_eq!(xml_attr_names(tag), vec!["<title\u{e9}".to_string()]);
        let tag = "<package </title\u{e9}> project=\"p\">";
        assert_eq!(find_attr(tag, "project"), None, "{tag:?}");
        assert_eq!(xml_attr_names(tag), vec!["</title\u{e9}".to_string()]);
        // Combining marks and symbols continue the name the
        // same way; an invalid child or close name in a tag
        // ends its attributes under the whole run.
        for inner in ["<title\u{301}/>", "<title\u{20ac}/>"] {
            assert_eq!(
                xml_elements(inner, "title").unwrap(),
                Vec::<&str>::new(),
                "{inner:?}"
            );
            assert!(xml_child_elements(inner, "title").is_err(), "{inner:?}");
            assert_eq!(scan_tag(inner, 0), None, "{inner:?}");
        }
        let tag = "<package <7devel project=\"p\"/>";
        assert_eq!(find_attr(tag, "project"), None, "{tag:?}");
        assert_eq!(xml_attr_names(tag), vec!["<7devel".to_string()]);
        let tag = "<package </7> project=\"p\">";
        assert_eq!(find_attr(tag, "project"), None, "{tag:?}");
        assert_eq!(xml_attr_names(tag), vec!["</7".to_string()]);
    }

    #[test]
    fn descendant_search_fails_on_a_malformed_searched_tag() {
        // The searched element's own tag carrying a construct, an
        // element, or a close tag, a non-XML-whitespace
        // separator, or junk abutting its name fails the
        // descendant search exactly as the child search, the
        // gate, and the document parser refuse it: never a
        // silently empty or partial list.
        for inner in [
            "<title <!-- c --> >x</title>",
            "<title <?pi?> >x</title>",
            "<title <![CDATA[z]]> >x</title>",
            "<title <!FOO bar> >x</title>",
            "<title <!-- c --> />",
            "<b \"a=\"junk <!-- c --> >x</b>",
            "<b\u{c}>x</b>",
            "<b\u{b}>x</b>",
            "<b\u{a0}>x</b>",
            "<build?>x</build>",
            "<b=x>x</b>",
            "<title><title <!-- c --> >x</title>y</title>",
            "<title><title\u{c}>x</title>y</title>",
            "<b <c>x</c> >y</b>",
            "<b <c> >x</b>",
            "<b </c> >x</b>",
            "<b <c/> >x</b>",
            "<b </b> >x",
            "<b c</b><b>x</b>",
            "<b>y</b><b <c>x</c> >z</b>",
            "<b><b <c>x</c> >y</b></b>",
            "<b a=\"1\" <c>x</c> >y</b>",
            "<b! <c>x</c> >y</b>",
        ] {
            let name = if inner.contains("build") {
                "build"
            } else if inner.contains("title") {
                "title"
            } else {
                "b"
            };
            assert!(xml_elements(inner, name).is_err(), "{inner:?}");
            assert!(xml_child_elements(inner, name).is_err(), "{inner:?}");
        }
        assert!(xml_reject_stray_text("<title <!-- c --> >x</title>", "package", "probe").is_err());
        assert!(XmlDoc::parse("<package><title <!-- c --> >x</title></package>").is_err());
        // A malformed tag that is not the searched element is
        // skipped and the element after it is found, as before.
        assert_eq!(
            xml_elements("<x <!-- c --> ><b>y</b></x>", "b").unwrap(),
            vec!["<b>y</b>"]
        );
        assert_eq!(
            xml_elements("<x\u{c}><b>y</b></x>", "b").unwrap(),
            vec!["<b>y</b>"]
        );
        // A tag naming some other element interrupted by an
        // element was never a tag: the recovery finds the
        // interrupting element inside it. The interrupted
        // element's own name fails the search above, exactly
        // as the construct-interrupted shape does.
        assert_eq!(
            xml_elements("<b <c>x</c> >y</b>", "c").unwrap(),
            vec!["<c>x</c>"]
        );
        assert_eq!(
            xml_elements("<other <b>inner</b> >x</other>", "b").unwrap(),
            vec!["<b>inner</b>"]
        );
        assert_eq!(
            xml_elements("<title <b>x</b></title>", "b").unwrap(),
            vec!["<b>x</b>"]
        );
        assert!(xml_elements("<title <b>x</b></title>", "title").is_err());
        assert!(xml_elements("<title < >x</title>", "title").is_err());
        // The spaced-slash empty rule keeps its pinned shape: a
        // form-feed before the slash is spacing, so the empty
        // element is found in both searches.
        assert_eq!(xml_elements("<b\u{c}/><b>x</b>", "b").unwrap().len(), 2);
        assert_eq!(
            xml_child_elements("<b\u{c}/><b>x</b>", "b").unwrap().len(),
            2
        );
    }

    #[test]
    fn markup_classification_is_one_rule_for_every_consumer() {
        // An apostrophe or an unbalanced bracket inside a
        // `<!...>` span with no `<` of its own does not flip the
        // construct to text in one consumer and markup in
        // another: it is markup everywhere.
        for markup in [
            "<!FOO don't>",
            "<!FOO [x>",
            "<!FOO a'b'c>",
            "<!ENTITY x 'y'>",
            "<!ENTITY x \"a>b\">",
            "<!FOO 'x>",
        ] {
            let inner = format!("{markup}<b>x</b>");
            assert_eq!(
                xml_elements(&inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{inner:?}"
            );
            assert_eq!(
                xml_child_elements(&inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{inner:?}"
            );
            assert!(
                xml_reject_stray_text(&inner, "package", "probe").is_ok(),
                "{inner:?}"
            );
            let xml = format!("<package>{inner}</package>");
            let err = XmlDoc::parse(&xml).unwrap_err();
            assert!(
                err.context.contains("markup inside the root element"),
                "{xml:?}: {}",
                err.context
            );
            assert_eq!(
                scan_tag(markup, 0),
                Some((markup.len(), false)),
                "{markup:?}"
            );
            // Nested inside a child the markup is preserved
            // verbatim, and inside a tag it is listed for the
            // gate with the attributes after it still readable.
            let xml = format!("<package><title>{markup}</title></package>");
            assert_eq!(XmlDoc::parse(&xml).unwrap().render(), xml, "{xml:?}");
            let tag = format!("<package {markup} project=\"p\"/>");
            assert_eq!(find_attr(&tag, "project").as_deref(), Some("p"), "{tag:?}");
        }
        // A bracketed section that closes properly still hides
        // its content whole, nested declarations included.
        for inner in [
            "<![INCLUDE[<!ENTITY x \"y\">]]><b>x</b>",
            "<![INCLUDE[<![INCLUDE[<b>hidden</b>]]>]]><b>x</b>",
            "<!FOO [ <b>hidden</b> ]><b>x</b>",
        ] {
            assert_eq!(
                xml_elements(inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{inner:?}"
            );
            assert!(
                xml_reject_stray_text(inner, "package", "probe").is_ok(),
                "{inner:?}"
            );
        }
        assert!(
            xml_reject_stray_text("<![INCLUDE[<title>hidden</title>]]>", "package", "probe")
                .is_err()
        );
        // A nested construct carrying an unbalanced bracket or
        // quote inside a bracketed section, or nested in a
        // declaration with no section at all, is markup whole
        // or truncated at the nested construct in every
        // consumer: the nested bracket no longer flips the
        // outer span to stray text at the gate while the
        // searches skip it and the parser refuses it as markup.
        for markup in [
            "<![INCLUDE[ <!FOO [x ]]>",
            "<!FOO [ <!BAR [x ]>",
            "<![INCLUDE[ <!FOO 'x ]]>",
            "<![INCLUDE[ <!-- [ --> ]]>",
            "<![INCLUDE[ <?pi [ ?> ]]>",
            "<![INCLUDE[ <![CDATA[[ ]]> ]]>",
            "<!FOO <!BAR>",
            "<!FOO <!BAR> <!BAZ> >",
            "<!A <!B <!BAR> > >",
            "<!FOO <!BAR> junk >",
            "<!FOO a=\"b\" <!BAR> >",
            "<!FOO 'x <!BAR> >",
            "<!FOO <!-- c --> >",
            "<!FOO <?pi?> >",
            "<!FOO <![CDATA[z]]> >",
            "<!FOO <!DOCTYPE x> >",
            "<![INCLUDE[ <b a=[> ]]>",
            "<![INCLUDE[ <!-- [ --> <b>hidden</b> ]]>",
        ] {
            let inner = format!("{markup}<b>x</b>");
            assert_eq!(
                xml_elements(&inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{inner:?}"
            );
            assert_eq!(
                xml_child_elements(&inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{inner:?}"
            );
            assert!(
                xml_reject_stray_text(&inner, "package", "probe").is_ok(),
                "{inner:?}"
            );
            let xml = format!("<package>{inner}</package>");
            let err = XmlDoc::parse(&xml).unwrap_err();
            assert!(
                err.context.contains("markup inside the root element"),
                "{xml:?}: {}",
                err.context
            );
            assert_eq!(
                scan_tag(markup, 0),
                Some((markup.len(), false)),
                "{markup:?}"
            );
            let xml = format!("<package><title>{markup}</title></package>");
            assert_eq!(XmlDoc::parse(&xml).unwrap().render(), xml, "{xml:?}");
            let tag = format!("<package {markup} project=\"p\"/>");
            assert_eq!(find_attr(&tag, "project").as_deref(), Some("p"), "{tag:?}");
        }
        // A modeled tag hidden in the nested construct is
        // rejected at the gate like one hidden in a properly
        // closed section.
        assert!(
            xml_reject_stray_text(
                "<![INCLUDE[ <!FOO [x <title>hidden</title> ]]>",
                "package",
                "probe"
            )
            .is_err()
        );
        // Trailing text after the nested construct with no
        // standalone `>` of its own, and an assignment in that
        // text, are not swallowed: the span truncates at the
        // nested construct, the text strays at the gate, and
        // inside a tag the assignment still reads as the
        // attribute it is.
        for inner in [
            "<!FOO <!BAR> junk<b>x</b>",
            "<!FOO <!BAR> name=\"x\" ><b>x</b>",
        ] {
            assert_eq!(
                xml_elements(inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{inner:?}"
            );
            assert!(
                xml_reject_stray_text(inner, "package", "probe").is_err(),
                "{inner:?}"
            );
            assert_eq!(scan_tag(inner, 0), Some((12, false)), "{inner:?}");
        }
        let tag = "<package <!FOO <!BAR> name=\"x\" > project=\"p\"/>";
        assert_eq!(find_attr(tag, "name").as_deref(), Some("x"), "{tag:?}");
        // A construct that never terminates as markup is a bare
        // fragment everywhere: the search finds the element
        // after it, the gate refuses the stray text, and the
        // parser preserves it nested as character data.
        for inner in [
            "<!FOO [x <b>x</b>",
            "<![INCLUDE[ x <b>x</b>",
            "<!FOO [x a=\"b\"><b>x</b>",
            "<!FOO <b>x</b>",
        ] {
            assert_eq!(
                xml_elements(inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{inner:?}"
            );
            assert!(
                xml_reject_stray_text(inner, "package", "probe").is_err(),
                "{inner:?}"
            );
            let xml = format!("<package><title>{inner}</title></package>");
            assert_eq!(XmlDoc::parse(&xml).unwrap().render(), xml, "{xml:?}");
        }
    }

    #[test]
    fn parse_errors_name_nested_and_root_constructs() {
        for (xml, named) in [
            (
                "<package><title><!-- never</title></package>",
                "unterminated comment",
            ),
            (
                "<package><title><![CDATA[never</title></package>",
                "unterminated CDATA section",
            ),
            (
                "<package><title><?pi never</title></package>",
                "unterminated processing instruction",
            ),
            (
                "<package><a><b><!-- never</b></a></package>",
                "unterminated comment",
            ),
            (
                "<package name=\"x\" <!-- c --> project=\"p\"/>",
                "bad root tag",
            ),
            ("<package <!-- c --> >x</package>", "bad root tag"),
            (
                "<package><title <!-- c --> >x</title></package>",
                "bad element tag",
            ),
        ] {
            let err = XmlDoc::parse(xml).unwrap_err();
            assert!(err.context.contains(named), "{xml:?}: {}", err.context);
        }
        // The gate names the nested construct too, at its offset.
        let err =
            xml_reject_stray_text("<title><!-- never</title>", "package", "probe").unwrap_err();
        assert!(
            err.context.contains("unterminated comment"),
            "{}",
            err.context
        );
    }

    #[test]
    fn scan_tag_refuses_invalid_name_tags() {
        for s in [
            "<7>",
            "<-b>",
            "<b\u{c}>",
            "<p\u{e4}cke/>",
            "<title\u{e9}/>",
            "<build?>",
            "</>",
            "</ >",
            "</p\u{e4}cke>",
            "<>",
            "< >",
        ] {
            assert_eq!(scan_tag(s, 0), None, "{s:?}");
        }
        // The valid shapes keep scanning whole, the spaced-slash
        // empty form included.
        assert_eq!(scan_tag("<b\u{c}/>", 0), Some((5, true)));
        assert_eq!(scan_tag("<b x=\"1\"/>", 0), Some((10, true)));
        assert_eq!(scan_tag("</b junk>", 0), Some((9, false)));
        assert_eq!(scan_tag("<!FOO don't>", 0), Some((12, false)));
        assert_eq!(scan_tag("<!FOO [x>", 0), Some((9, false)));
        assert_eq!(find_tag_end("<title\u{e9} name=\"x\">rest"), None);
        assert_eq!(find_tag_end("title\u{e9} name=\"x\">rest"), None);
    }

    #[test]
    fn unbalanced_bracket_markup_scans_stay_linear() {
        // Correctness at a scale the rescanning walk made
        // multi-second: unbalanced-bracket markup repeated
        // before the element, in every consumer that walks it.
        for construct in [
            "<!FOO [x ",
            "<![INCLUDE[ x ",
            "<!FOO [ 'x ",
            "<![INCLUDE[ <!FOO [x ]]>",
            "<!FOO <!BAR> ",
            "<!A ",
        ] {
            let inner = format!("{}<b>x</b>", construct.repeat(20_000));
            assert_eq!(
                xml_elements(&inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{construct:?}"
            );
            assert_eq!(
                xml_child_elements(&inner, "b").unwrap(),
                vec!["<b>x</b>"],
                "{construct:?}"
            );
            assert!(!xml_has_markup(&inner, "<!--"), "{construct:?}");
            let xml = format!("<package><title>{inner}</title></package>");
            assert_eq!(XmlDoc::parse(&xml).unwrap().render(), xml, "{construct:?}");
            // The `<!A ` chain's innermost construct is core
            // markup ending at the tag's `>` in a tag, swallowing
            // the name there; the searches above are its
            // linearity shape.
            if !construct.contains('\'') && construct != "<!A " {
                let tag = format!("<package {}name=\"last\">", construct.repeat(20_000));
                assert_eq!(
                    find_attr(&tag, "name").as_deref(),
                    Some("last"),
                    "{construct:?}"
                );
            }
        }
        // Balanced brackets far apart aborting at a later `<`
        // stay linear the same way.
        let inner = format!("{}<x>", "<!FOO [ ".repeat(10_000) + &"] ".repeat(10_000));
        assert_eq!(xml_elements(&inner, "b").unwrap(), Vec::<&str>::new());
    }

    #[test]
    fn markup_profile_answers_match_direct_scans() {
        // The cached profile must answer every later construct
        // exactly as a direct scan would: bracket depth, quote
        // pairing, abort, and fallback included. A deterministic
        // corpus of construct fragments, queried in walk order.
        let pieces = [
            "<!FOO ",
            "<!ENTITY x ",
            "<![INCLUDE[",
            "'",
            "\"",
            "[",
            "]",
            "<b>",
            "</b>",
            ">",
            "<",
            "x ",
            "don't",
            "]]>",
            "<!-- c -->",
            "<?pi?>",
            " ",
            "=",
            "y",
            "<!BAR [",
            "'v'",
            "\"a>b\"",
            "</title>",
            "<title>",
        ];
        let mut state = 0x9e37_79b9u32;
        let mut next = move || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 16) as usize
        };
        for _ in 0..300 {
            let mut text = String::new();
            for _ in 0..80 {
                text.push_str(pieces[next() % pieces.len()]);
            }
            let mut cache: Option<MarkupCache> = None;
            for (at, _) in text.match_indices("<!") {
                let rest = &text[at..];
                if rest.starts_with("<!--")
                    || rest.starts_with("<![CDATA[")
                    || rest
                        .get(2..9)
                        .is_some_and(|word| word.eq_ignore_ascii_case("doctype"))
                {
                    continue;
                }
                let direct = markup_scan_direct(&text, at);
                let answered = match cache.as_mut().and_then(|cached| cached.query(&text, at)) {
                    Some(answer) => answer,
                    None => {
                        if direct.proper {
                            cache = None;
                        } else {
                            cache = Some(MarkupCache::build(&text, at, direct.scan_end));
                        }
                        direct.end
                    }
                };
                assert_eq!(answered, direct.end, "{text:?} at {at}");
            }
        }
    }

    #[test]
    fn malformed_searched_tag_siblings_fail_closed() {
        // A malformed searched tag after a good element fails
        // the whole search, never a partial list; the same
        // shape nested inside an open match fails too.
        for inner in [
            "<title>y</title><title <!-- c --> >x</title>",
            "<title><title <!-- c --> /></title>",
            "<b\u{7f}>x</b>",
        ] {
            let name = if inner.contains("title") {
                "title"
            } else {
                "b"
            };
            assert!(xml_elements(inner, name).is_err(), "{inner:?}");
        }
        // A longer invalid name nested inside a match is
        // character data the span preserves whole.
        assert_eq!(
            xml_elements("<title><title\u{e9}>x</title\u{e9}></title>", "title").unwrap(),
            vec!["<title><title\u{e9}>x</title\u{e9}></title>"]
        );
        // Attribute text after an unbalanced construct inside
        // a tag still reads: the construct is a bare fragment
        // there, not a declaration swallowing the attributes.
        let tag = "<package <!FOO [x name=\"last\" project=\"p\">";
        assert_eq!(find_attr(tag, "name").as_deref(), Some("last"));
        assert_eq!(find_attr(tag, "project").as_deref(), Some("p"));
        // Root and element naming for the invalid shapes.
        for (xml, named) in [
            ("<package\u{e9}/>", "bad root name"),
            ("<package <b>", "bad root tag"),
            ("<7devel <b>", "bad root name"),
        ] {
            let err = XmlDoc::parse(xml).unwrap_err();
            assert!(err.context.contains(named), "{xml:?}: {}", err.context);
        }
        assert_eq!(
            xml_element_span("<b\u{c}>x</b>", 0, "b").map(|(_, end)| end),
            None
        );
        assert_eq!(
            xml_element_span("<title\u{e9}>x</title\u{e9}>", 0, "title").map(|(_, end)| end),
            None
        );
    }
}
