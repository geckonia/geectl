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

use std::borrow::Cow;

use quick_xml::escape::{resolve_xml_entity, EscapeError};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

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

/// True when a tag's raw content holds a `<` outside a quoted
/// attribute value. The library scans such a span as one tag, but
/// the `>` that ended it belongs to a later construct (`<b c</a>`):
/// it is bare text, not a tag. A `<` inside quotes is a value.
fn tag_has_bare_lt(content: &str) -> bool {
    let mut quote: Option<char> = None;
    for c in content.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '<' => return true,
                _ => {}
            },
        }
    }
    false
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
}

impl<'a> EventWalk<'a> {
    fn new(xml: &'a str) -> Self {
        Self::from_offset(xml, 0)
    }

    fn from_offset(xml: &'a str, base: usize) -> Self {
        let mut reader = Reader::from_str(&xml[base..]);
        let config = reader.config_mut();
        config.trim_text(false);
        config.check_end_names = false;
        config.allow_dangling_amp = true;
        config.allow_unmatched_ends = true;
        EventWalk { xml, base, reader }
    }

    /// Resume scanning at `offset`, past a construct that failed.
    fn resume_at(&mut self, offset: usize) {
        *self = Self::from_offset(self.xml, offset);
    }

    /// The next event and its raw span, None at the end of input, or
    /// the offset of a construct the reader could not scan.
    fn next_event(&mut self) -> Option<Result<(usize, usize, Event<'a>), usize>> {
        let start = self.base + self.reader.buffer_position() as usize;
        match self.reader.read_event() {
            Ok(Event::Eof) => None,
            Ok(event) => {
                let end = self.base + self.reader.buffer_position() as usize;
                Some(Ok((start, end, event)))
            }
            Err(_) => Some(Err(start)),
        }
    }
}

/// Scan a tag starting at `start` (the `<`) to just past its closing
/// `>`, respecting quoted attribute values (a `>` inside quotes does
/// not end the tag). Returns the end index and whether the tag is
/// self-closing (`/>`). None when the tag never closes.
pub(crate) fn scan_tag(xml: &str, start: usize) -> Option<(usize, bool)> {
    let mut walk = EventWalk::from_offset(xml, start);
    match walk.next_event()? {
        Ok((_, end, Event::Empty(_))) => Some((end, true)),
        Ok((_, end, Event::Start(_) | Event::End(_))) => Some((end, false)),
        Ok((_, end, Event::Comment(_) | Event::PI(_) | Event::Decl(_))) => Some((end, false)),
        Ok((_, end, Event::CData(_) | Event::DocType(_))) => Some((end, false)),
        _ => None,
    }
}

/// Run `read` over the attributes of a tag's text, as the library
/// scans them: the text may be a whole element, an open tag with or
/// without its brackets, or bare attribute text
/// (`name="foo" project="bar"`). `read` also gets the candidate tag
/// text the attributes borrow from and the offset of the caller's
/// text inside it, so a value's span maps back to the caller's
/// slice. Malformed attributes are skipped by the caller, never
/// fatal: a malformed occurrence does not stop the scan, and the
/// first well-formed occurrence of a name wins.
fn with_tag_attributes<R>(
    tag: &str,
    read: impl FnOnce(&str, usize, BytesStart<'_>) -> R,
) -> Option<R> {
    let (candidate, offset) = if tag.starts_with('<') {
        let mut candidate = tag.to_string();
        if !candidate.ends_with('>') {
            candidate.push('>');
        }
        (candidate, 0)
    } else {
        (format!("<x {tag}>"), 3)
    };
    let mut walk = EventWalk::new(&candidate);
    let start = match walk.next_event()? {
        Ok((_, _, Event::Start(start) | Event::Empty(start))) => start,
        _ => return None,
    };
    Some(read(&candidate, offset, start))
}

/// The raw slice of attribute `name` in a tag's text, quotes stripped
/// and nothing else done: no unescaping, no blank rule. The one scan
/// `find_attr` and `tag_attr` share — the readers differ only in what
/// they do with the slice (unescape it, or hand it back raw), never in
/// how they find it. The name must match exactly, so `project=` does
/// not match `target_project=`, and a `name=` inside an earlier
/// attribute's value does not match either. Whitespace around `=` is
/// allowed, either quote style works, and a malformed occurrence (an
/// unquoted value) is skipped, not fatal — the attribute may still
/// follow. None when the attribute is absent or malformed throughout.
pub(crate) fn find_attr_raw<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    if name.is_empty() {
        return None;
    }
    let span = with_tag_attributes(tag, |candidate, offset, start| {
        for attribute in start.attributes().with_checks(false) {
            let Ok(attribute) = attribute else {
                continue;
            };
            if attribute.key.as_ref() != name {
                continue;
            }
            let Cow::Borrowed(value) = attribute.value else {
                return None;
            };
            // The value borrows from the candidate, which carries
            // the caller's text verbatim at `offset`: map its span
            // back.
            let value_start = value.as_ptr() as usize - candidate.as_ptr() as usize;
            let start = value_start.checked_sub(offset)?;
            return Some((start, start + value.len()));
        }
        None
    })??;
    tag.get(span.0..span.1)
}

/// The attribute names on a tag's text, in order, without
/// duplicates. A name inside an earlier attribute's value is not an
/// attribute, and a malformed occurrence carries no name.
pub(crate) fn xml_attr_names(tag: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let _ = with_tag_attributes(tag, |_, _, start| {
        for attribute in start.attributes().with_checks(false) {
            let Ok(attribute) = attribute else {
                continue;
            };
            let name = attribute.key.as_ref();
            if !names.iter().any(|seen| seen == name) {
                names.push(name.to_string());
            }
        }
    });
    names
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
/// character. The library decodes; the splice around its errors is
/// what keeps the unrecognized parts verbatim.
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
                out.push_str(&rest[range.start..]);
                return out;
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
/// specials, as the library escapes them.
pub(crate) fn xml_escape(s: &str) -> String {
    quick_xml::escape::escape(s).into_owned()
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
                Event::Text(_) | Event::GeneralRef(_) if xml_content_blank(&text[start..end]) => {
                    continue;
                }
                Event::Comment(_) | Event::PI(_) | Event::Decl(_) => continue,
                event => return Some((start, end, event.into_owned())),
            }
        }
    }
    let mut walk = EventWalk::new(text);
    let Some((root_start, tag_end, root)) = skip_misc(&mut walk, text) else {
        return text;
    };
    let root_end = match &root {
        Event::Empty(start) if is_valid_name(start.name().as_ref()) => tag_end,
        Event::Start(start) if is_valid_name(start.name().as_ref()) => {
            match scan_element_end(&mut walk, start.name().as_ref()) {
                Some(end) => end,
                None => return text,
            }
        }
        _ => return text,
    };
    // Only misc may follow the root.
    loop {
        match walk.next_event() {
            None => return &text[root_start..root_end],
            Some(Ok((start, end, Event::Text(_) | Event::GeneralRef(_))))
                if xml_content_blank(&text[start..end]) => {}
            Some(Ok((_, _, Event::Comment(_) | Event::PI(_) | Event::Decl(_)))) => {}
            _ => return text,
        }
    }
}

/// Scan from just past an element's open tag to just past its close
/// tag, honouring nesting. A close tag that matches an open element
/// on the stack closes everything up to it; a close tag matching
/// nothing open is ignored, as the former scanner ignored it. None
/// when the element never closes or a construct inside it cannot be
/// scanned.
fn scan_element_end(walk: &mut EventWalk<'_>, name: &str) -> Option<usize> {
    let mut stack: Vec<String> = vec![name.to_string()];
    loop {
        let (event_start, end, event) = match walk.next_event()? {
            Ok(found) => found,
            Err(_) => return None,
        };
        match event {
            Event::Start(start) => {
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
                stack.push(nested.to_string());
            }
            Event::Empty(start) => {
                if !is_valid_name(start.name().as_ref()) || tag_has_bare_lt(&start) {
                    walk.resume_at(event_start + 1);
                    continue;
                }
            }
            Event::End(close) => {
                let qname = close.name();
                let close = qname.as_ref();
                if let Some(at) = stack.iter().rposition(|open| open == close) {
                    stack.truncate(at);
                    if stack.is_empty() {
                        return Some(end);
                    }
                }
            }
            _ => {}
        }
    }
}

impl XmlDoc {
    /// Parse `xml` into a document. An optional `<?xml ...?>` prolog
    /// is skipped; anything else malformed (an unclosed tag, a
    /// mismatched close, junk after the root) is an error.
    pub(crate) fn parse(xml: &str) -> Result<XmlDoc, GeectlError> {
        let malformed = |what: &str| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS XML document: {what}"),
            )
        };
        let text = xml.trim();
        let mut walk = EventWalk::new(text);
        let mut event = walk.next_event();
        // An optional prolog: one processing instruction, then the
        // root element.
        if let Some(Ok((_, _, Event::Decl(_) | Event::PI(_)))) = event {
            event = walk.next_event();
        }
        let (root_start, tag_end, root) = match event {
            Some(Ok(found)) => found,
            Some(Err(_)) => return Err(malformed("unterminated root tag")),
            None => return Err(malformed("no root element")),
        };
        let (root_name, self_closing) = match &root {
            Event::Start(start) => (start.name().as_ref().to_string(), false),
            Event::Empty(start) => (start.name().as_ref().to_string(), true),
            _ => return Err(malformed("no root element")),
        };
        if !is_valid_name(&root_name) {
            return Err(malformed("bad root name"));
        }
        // The root open tag without its closing `>` (and without a
        // trailing `/` for a self-closing root). A self-closing root
        // written `<tag ... />` also leaves a trailing space in the
        // open tag; drop it so attribute edits render cleanly
        // (`<tag ... rev="42"/>`, not `<tag ...  rev="42"/>`).
        let mut root_open = text[root_start..tag_end - 1].to_string();
        if self_closing {
            root_open.pop();
            root_open.truncate(root_open.trim_end().len());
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
                Some(Err(_)) => return Err(malformed("unterminated element")),
                None => return Err(malformed("unclosed root element")),
            };
            match event {
                Event::End(close) => {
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
                Event::Start(child) => {
                    let name = child.name().as_ref().to_string();
                    if !is_valid_name(&name) {
                        return Err(malformed("bad element name"));
                    }
                    let Some(elem_end) = scan_element_end(&mut walk, &name) else {
                        return Err(malformed("unterminated element"));
                    };
                    children.push(XmlEntry {
                        name: Some(name),
                        raw: text[start..elem_end].to_string(),
                        text: false,
                    });
                }
                Event::Empty(child) => {
                    let name = child.name().as_ref().to_string();
                    if !is_valid_name(&name) {
                        return Err(malformed("bad element name"));
                    }
                    children.push(XmlEntry {
                        name: Some(name),
                        raw: text[start..end].to_string(),
                        text: false,
                    });
                }
                Event::Text(_) | Event::GeneralRef(_) => {
                    // Character data, kept verbatim; adjacent text
                    // (an entity reference splits it) is one entry.
                    match children.last_mut() {
                        Some(last) if last.text => last.raw.push_str(&text[start..end]),
                        _ => children.push(XmlEntry {
                            name: None,
                            raw: text[start..end].to_string(),
                            text: true,
                        }),
                    }
                }
                Event::Comment(_)
                | Event::PI(_)
                | Event::Decl(_)
                | Event::CData(_)
                | Event::DocType(_) => {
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
                Event::Eof => return Err(malformed("unclosed root element")),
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

    /// The span of attribute `name`'s value in the root open tag.
    fn root_attr_value_span(&self, name: &str) -> Option<(usize, usize)> {
        let raw = find_attr_raw(&self.root_open, name)?;
        let start = raw.as_ptr() as usize - self.root_open.as_ptr() as usize;
        Some((start, start + raw.len()))
    }

    /// Set attribute `name` on the root element to `value`, replacing
    /// it when it is already there. The value is replaced in place,
    /// keeping the attribute's position and quoting.
    pub(crate) fn set_root_attr(&mut self, name: &str, value: &str) {
        let escaped = xml_escape(value);
        if let Some((start, end)) = self.root_attr_value_span(name) {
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

    /// The raw text of the first child element named `name`, or None
    /// when there is no such child. Text, comments, and processing
    /// instructions are never elements, so they are never returned.
    pub(crate) fn child(&self, name: &str) -> Option<String> {
        self.children
            .iter()
            .find(|child| child.name.as_deref() == Some(name))
            .map(|child| child.raw.clone())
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
        self.children
            .iter()
            .any(|child| child.name.is_some() || !child.raw.trim().is_empty())
    }

    /// Remove attribute `name` from the root element, when it is
    /// there. The whitespace before the attribute goes with it, so
    /// the tag stays well-formed.
    pub(crate) fn remove_root_attr(&mut self, name: &str) {
        let Some((value_start, value_end)) = self.root_attr_value_span(name) else {
            return;
        };
        // Walk back from the value over its opening quote, the `=`,
        // and the attribute name; the span is only removed when what
        // precedes the value is exactly that attribute.
        let bytes = self.root_open.as_bytes();
        let mut at = value_start;
        if at == 0 || !matches!(bytes[at - 1], b'"' | b'\'') {
            return;
        }
        at -= 1;
        while at > 0 && bytes[at - 1].is_ascii_whitespace() {
            at -= 1;
        }
        if at == 0 || bytes[at - 1] != b'=' {
            return;
        }
        at -= 1;
        while at > 0 && bytes[at - 1].is_ascii_whitespace() {
            at -= 1;
        }
        if at < name.len() || &self.root_open[at - name.len()..at] != name {
            return;
        }
        let mut start = at - name.len();
        while start > 0 && bytes[start - 1].is_ascii_whitespace() {
            start -= 1;
        }
        // The closing quote follows the value.
        self.root_open.replace_range(start..value_end + 1, "");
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
        if xml.trim_start().starts_with("<?") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("not a single element: {xml:?}"),
            ));
        }
        // Only the validation and the name matter: the raw fragment
        // is appended, so the document keeps its own formatting.
        let parsed = XmlDoc::parse(xml).map_err(|_| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("not a single element: {xml:?}"),
            )
        })?;
        self.children.push(XmlEntry {
            name: Some(parsed.root_name),
            raw: xml.trim().to_string(),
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
        if xml.trim_start().starts_with("<?") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("not a single <{name}> element: {xml:?}"),
            ));
        }
        let parsed = XmlDoc::parse(xml).map_err(|_| {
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
            raw: xml.trim().to_string(),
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
/// text after a tag name, or a whole tag's text.
pub(crate) fn find_tag_end(s: &str) -> Option<usize> {
    // Scan `s` as the tail of a tag: a dummy name when `s` starts
    // with attribute text, the text itself when it starts with a
    // name.
    let (candidate, prefix) = if s.starts_with(|c: char| c.is_whitespace() || c == '/' || c == '>')
    {
        (format!("<x{s}"), 2)
    } else {
        (format!("<{s}"), 1)
    };
    let mut walk = EventWalk::new(&candidate);
    match walk.next_event()? {
        Ok((_, end, Event::Start(_) | Event::Empty(_) | Event::End(_))) => Some(end - prefix - 1),
        _ => None,
    }
}

/// Skip a leading XML prolog (`<?xml ...?>`) in `body`, if present.
/// The input is expected to be already trimmed: a prolog is only
/// recognised at the very start, and anything after it is trimmed of
/// leading whitespace. Without a prolog the input is returned
/// unchanged. The prolog must terminate (`?>`) — an unterminated
/// prolog is an error, not a missing document — and `<?xmlfoo` is not
/// a prolog at all, so it is an error too.
pub(crate) fn skip_xml_prolog(body: &str) -> Result<&str, ()> {
    let Some(after) = body.strip_prefix("<?xml") else {
        return Ok(body);
    };
    let first = after.chars().next();
    if !matches!(first, Some(c) if c.is_whitespace() || c == '?') {
        return Err(());
    }
    let mut walk = EventWalk::new(body);
    match walk.next_event() {
        Some(Ok((_, end, Event::Decl(_)))) => Ok(body[end..].trim_start()),
        _ => Err(()),
    }
}

/// Each occurrence of element `name` in `body`, as its full text
/// including the tags. The tag name must end at whitespace, `/`, or
/// `>` (so `<resultlist>` never matches a search for `<result`). The
/// search reads through the shared child walk, so an element hidden
/// in a comment or a CDATA section is never found, and nested
/// elements of the same name read as one whole element. An
/// unterminated element is a server error: the scan fails instead of
/// returning the partial list, so a truncated document never reads
/// as a smaller matrix.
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
    Ok(spans
        .iter()
        .map(|&(start, _, elem_end, _)| &body[start..elem_end])
        .collect())
}

/// The index just past the element starting at `start` (the `<` of
/// its opening tag), honouring nesting of the same element name.
/// None when the element is unterminated. The opening tag must not be
/// self-closing: the caller checks that first.
pub(crate) fn xml_element_end(inner: &str, start: usize, name: &str) -> Option<usize> {
    let mut walk = EventWalk::from_offset(inner, start);
    let (_, _, event) = match walk.next_event()? {
        Ok(found) => found,
        Err(_) => return None,
    };
    match event {
        Event::Start(open) if open.name().as_ref() == name => scan_element_end(&mut walk, name),
        _ => None,
    }
}

/// True when `text` carries a comment (`marker` is `<!--`) or a
/// processing instruction (`marker` is `<?`) as markup, at any
/// depth: inside a quoted attribute value or a CDATA section the
/// marker is literal text, and a quote in element text does not hide
/// a later comment.
pub(crate) fn xml_has_markup(text: &str, marker: &str) -> bool {
    let mut walk = EventWalk::new(text);
    loop {
        match walk.next_event() {
            None => return false,
            Some(Ok((_, _, Event::Comment(_)))) if marker == "<!--" => return true,
            Some(Ok((_, _, Event::PI(_) | Event::Decl(_)))) if marker == "<?" => return true,
            Some(Ok(_)) => {}
            // An unterminated comment or instruction is still the
            // markup the caller refuses to drop.
            Some(Err(at)) => return text[at..].starts_with(marker),
        }
    }
}

/// Why the child walk could not scan the construct at a `<`: the
/// construct never terminates, or the tag name is empty or invalid.
/// `child` names the element whose end was missing, when the scan
/// got that far.
pub(crate) enum XmlScanError<'a> {
    Unterminated { at: usize, child: Option<&'a str> },
    EmptyName { at: usize },
    InvalidName { at: usize },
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
    /// Other markup (`<!...>` that is neither a comment nor CDATA),
    /// as its full text.
    Markup { start: usize, text: &'a str },
    /// A closing tag at this level, with its byte offset in the
    /// scanned content.
    CloseTag { start: usize },
    /// A child element: its tag name, its byte offset, the offset
    /// just past its opening tag, the offset just past the whole
    /// element, and whether the opening tag is self-closing.
    Element {
        start: usize,
        name: &'a str,
        tag_end: usize,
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
    let name_len = after_lt
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
        .unwrap_or(after_lt.len());
    let name = &after_lt[..name_len];
    is_valid_name(name).then_some(name)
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
                }));
            }
        };
        let inner = self.inner;
        Some(Ok(match event {
            Event::Text(_) | Event::GeneralRef(_) => XmlChild::Text {
                start,
                text: &inner[start..end],
            },
            Event::Comment(_) => XmlChild::Comment {
                start,
                text: &inner[start..end],
            },
            Event::PI(_) | Event::Decl(_) => XmlChild::Pi {
                start,
                text: &inner[start..end],
            },
            Event::CData(_) => XmlChild::Cdata { start },
            Event::DocType(_) => XmlChild::Markup {
                start,
                text: &inner[start..end],
            },
            Event::End(_) => XmlChild::CloseTag { start },
            Event::Empty(open) => {
                let qname = open.name();
                let name = qname.as_ref();
                if name.is_empty() {
                    self.walk.resume_at(start + 1);
                    return Some(Err(XmlScanError::EmptyName { at: start }));
                }
                if !is_valid_name(name) {
                    self.walk.resume_at(start + 1);
                    return Some(Err(XmlScanError::InvalidName { at: start }));
                }
                // The name borrows from the input, not the event:
                // it starts just past the `<`.
                XmlChild::Element {
                    start,
                    name: &inner[start + 1..start + 1 + name.len()],
                    tag_end: end,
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
                if !is_valid_name(name) {
                    self.walk.resume_at(start + 1);
                    return Some(Err(XmlScanError::InvalidName { at: start }));
                }
                let name = &inner[start + 1..start + 1 + name.len()];
                match scan_element_end(&mut self.walk, name) {
                    Some(elem_end) => XmlChild::Element {
                        start,
                        name,
                        tag_end: end,
                        elem_end,
                        self_closing: false,
                    },
                    None => {
                        self.walk.resume_at(start + 1);
                        return Some(Err(XmlScanError::Unterminated {
                            at: start,
                            child: Some(name),
                        }));
                    }
                }
            }
            Event::Eof => return None,
        }))
    }
}

/// The descendant elements named `name` in `inner`, each as its byte
/// offset, the offset just past its opening tag, the offset just past
/// the whole element, and whether the opening tag is self-closing.
/// A match is never descended into; any other element is, so a match
/// hidden in a comment or a CDATA section is never found and a match
/// nested in another element is. Malformed content that is not the
/// searched element is skipped — the failed `<` reads as text, as
/// the marker search before it never parsed that content at all —
/// while an unterminated searched element ends the scan with the
/// fact, never a partial list.
pub(crate) fn xml_descendant_spans<'a>(
    inner: &'a str,
    name: &str,
) -> Result<Vec<(usize, usize, usize, bool)>, XmlScanError<'a>> {
    // One event walk, not recursion and not a rescan per nesting
    // level: a hostile deeply-nested document must not exhaust the
    // call stack or the clock. A match is scanned whole and never
    // descended into; any other element is descended into by
    // walking on, and a comment or CDATA section is one opaque
    // event, never a place a match can hide.
    let mut out = Vec::new();
    let mut walk = EventWalk::new(inner);
    loop {
        let (start, end, event) = match walk.next_event() {
            None => return Ok(out),
            Some(Ok(found)) => found,
            Some(Err(at)) => {
                // Malformed content that is not the searched
                // element is skipped past its `<`; the searched
                // element itself, unterminated, is a failure.
                if let Some(found) = construct_name(inner, at).filter(|found| *found == name) {
                    return Err(XmlScanError::Unterminated {
                        at,
                        child: Some(found),
                    });
                }
                walk.resume_at(at + 1);
                continue;
            }
        };
        match event {
            Event::Empty(open) => {
                let qname = open.name();
                if qname.as_ref() == name {
                    out.push((start, end, end, true));
                }
            }
            Event::Start(open) => {
                let qname = open.name();
                let tag_name = qname.as_ref();
                if !is_valid_name(tag_name) {
                    walk.resume_at(start + 1);
                    continue;
                }
                if tag_name == name {
                    match scan_element_end(&mut walk, name) {
                        Some(elem_end) => out.push((start, end, elem_end, false)),
                        None => {
                            return Err(XmlScanError::Unterminated {
                                at: start,
                                child: Some(&inner[start + 1..start + 1 + name.len()]),
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// The direct child elements named `name` in `inner` (the content
/// between an element's open and close tags), as their full text
/// including the tags. Unlike [`xml_elements`], this does not descend:
/// a `<package>` inside a `<cycle>` is a grandchild, not a child, and
/// is skipped. A malformed remainder — an unterminated child,
/// comment, processing instruction, or markup, a missing tag end, an
/// empty tag name, a missing element end, or a stray closing tag at
/// this level — is a server error, never a partial list: like
/// [`xml_elements`], the caller treats the missing content as malformed.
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
/// readers search raw text and would still find it there. Unmodeled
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
    // occurs as a tag (not as a longer name like `<archx>`).
    let hidden_tag = |span: &str| -> Option<(&str, usize)> {
        for &(tag, _) in modeled_children {
            let marker = format!("<{tag}");
            let mut from = 0;
            while let Some(rel) = span[from..].find(&marker) {
                let at = from + rel;
                let after = &span[at + marker.len()..];
                if after
                    .chars()
                    .next()
                    .is_none_or(|c| c.is_whitespace() || c == '/' || c == '>')
                {
                    return Some((tag, at));
                }
                from = at + marker.len();
            }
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
            Err(XmlScanError::Unterminated { at, child }) => {
                return Err(match child {
                    Some(child) => unterminated_child(child, at),
                    None => unterminated(at),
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
            XmlChild::Comment { start, text }
            | XmlChild::Pi { start, text }
            | XmlChild::Markup { start, text } => {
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
                    let tail = &inner[tag_end..elem_end];
                    let close = tail.rfind('<').unwrap_or(tail.len());
                    if let Some(rel) = tail[..close].find('<') {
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
                    let tail = &inner[tag_end..elem_end];
                    let close = tail.rfind('<').unwrap_or(tail.len());
                    for inner_child in XmlChildren::new(&tail[..close]) {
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
                            Ok(XmlChild::Comment { start, text })
                            | Ok(XmlChild::Pi { start, text })
                            | Ok(XmlChild::Markup { start, text }) => {
                                if let Some((tag, rel)) = hidden_tag(text) {
                                    return Err(hidden_modeled_tag(tag, tag_end + start + rel));
                                }
                            }
                            Err(XmlScanError::Unterminated { at, child }) => {
                                return Err(match child {
                                    Some(child) => unterminated_child(child, tag_end + at),
                                    None => unterminated(tag_end + at),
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
        assert!(doc
            .append_element("<?xml version=\"1.0\"?><repository name=\"x\"/>")
            .is_err());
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
        assert!(doc
            .replace_or_insert_element("build", "<publish><disable/></publish>")
            .is_err());
        assert!(doc.replace_or_insert_element("build", "not xml").is_err());
        assert!(doc.replace_or_insert_element("build", "<build>").is_err());
        // A prolog-prefixed fragment is rejected too: it would embed
        // the prolog mid-document.
        assert!(doc
            .replace_or_insert_element("build", "<?xml version=\"1.0\"?><build><disable/></build>")
            .is_err());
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
        assert!(spans[0].3);
    }

    #[test]
    fn xml_element_end_skips_a_nested_tag_whole() {
        // A `<!--` inside a nested tag's quoted attribute value
        // is not a comment opener: the tag is skipped whole and
        // its close still ends the element.
        let inner = "<a><b title=\"<!--\">x</b></a>";
        assert_eq!(xml_element_end(inner, 0, "a"), Some(inner.len()));
        let inner = "<a><b title=\"<!--\">x</b></a><package name=\"p\"/>";
        let found = xml_child_elements(inner, "package").unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("name=\"p\""));
    }

    #[test]
    fn xml_element_end_bare_lt_in_text_still_parses() {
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
        assert_eq!(xml_element_end("<a>1 <2</a>", 0, "a"), Some(11));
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
        assert_eq!(xml_element_end("<a>text <b</a>", 0, "a"), Some(14));
        assert_eq!(xml_element_end("<a>a <b c</a>", 0, "a"), Some(13));
        // The same-name branch has the same guard.
        assert_eq!(xml_element_end("<a>a <a b</a>", 0, "a"), Some(13));
        assert_eq!(xml_element_end("<a>text <a</a>", 0, "a"), Some(14));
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
        assert!(doc
            .render()
            .contains("project='p' name=\"renamed\"  weird = \"a>b\""));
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
        assert!(xml_reject_stray_text(
            "\n  <arch>x86_64</arch>\n  <path project=\"p\" repository=\"r\"/>\n",
            "repository",
            "OBS project meta response"
        )
        .is_ok());
        assert!(xml_reject_stray_text(
            "<!-- note --><arch>x86_64</arch><?pi data?>",
            "repository",
            "OBS project meta response"
        )
        .is_ok());
        // Text left after a whole child is still stray, CDATA or not.
        assert!(xml_reject_stray_text(
            "<arch><![CDATA[x]]></arch>]]>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
    }

    #[test]
    fn xml_reject_stray_text_rejects_text_between_children() {
        assert!(xml_reject_stray_text(
            "stray<arch>x86_64</arch>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<arch>x86_64</arch>stray",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<arch>x86_64</arch> stray <path project=\"p\" repository=\"r\"/>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(
            xml_reject_stray_text("   stray   ", "repository", "OBS project meta response")
                .is_err()
        );
        // NBSP is character data, not whitespace: it is stray text.
        assert!(xml_reject_stray_text(
            "<arch>x86_64</arch>\u{a0}",
            "repository",
            "OBS project meta response"
        )
        .is_err());
    }

    #[test]
    fn xml_reject_stray_text_rejects_any_cdata_section() {
        assert!(xml_reject_stray_text(
            "<![CDATA[stray]]>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(
            xml_reject_stray_text("<![CDATA[]]>", "repository", "OBS project meta response")
                .is_err()
        );
        assert!(xml_reject_stray_text(
            "<arch>x86_64</arch><![CDATA[x]]>",
            "download",
            "OBS project meta response"
        )
        .is_err());
    }

    #[test]
    fn xml_reject_stray_text_rejects_cdata_inside_a_modeled_child() {
        // The readers decode entities only, so a section here would read
        // as the literal wrapper. The `<![CDATA[x></arch>]]>` shape still
        // ends the child where the CDATA-aware walk says it ends.
        assert!(xml_reject_stray_text(
            "<arch><![CDATA[x86_64]]></arch>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<arch><![CDATA[x></arch>]]></arch>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<archfilter><![CDATA[x86_64]]></archfilter>",
            "download",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<pubkey><![CDATA[key]]></pubkey>",
            "download",
            "OBS project meta response"
        )
        .is_err());
        // A section inside a child no reader reads as a value is
        // skipped with the child.
        assert!(xml_reject_stray_text(
            "<status><![CDATA[x]]></status>",
            "repository",
            "OBS project meta response"
        )
        .is_ok());
    }

    #[test]
    fn xml_reject_stray_text_rejects_markup_inside_a_modeled_child() {
        // The readers return the child's text verbatim (entities
        // only), so a comment, processing instruction, or nested
        // tag inside a modeled text child would read as the literal
        // value — including a close-looking sequence inside the
        // comment or CDATA section, which the descendant readers
        // would also truncate on.
        assert!(xml_reject_stray_text(
            "<arch>x<!-- c --></arch>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<arch>x<!-- </arch> --></arch>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<arch><![CDATA[</arch>]]></arch>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<arch><b>x86_64</b></arch>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<arch>x<?pi data?></arch>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<archfilter>x<!-- </archfilter> --></archfilter>",
            "download",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<pubkey>key<!-- </pubkey> --></pubkey>",
            "download",
            "OBS project meta response"
        )
        .is_err());
        // Plain text with entities still parses: only literal
        // markup is rejected.
        assert!(xml_reject_stray_text(
            "<arch>x86_64</arch>",
            "repository",
            "OBS project meta response"
        )
        .is_ok());
        assert!(xml_reject_stray_text(
            "<archfilter>x86_64&amp;arm</archfilter>",
            "download",
            "OBS project meta response"
        )
        .is_ok());
    }

    #[test]
    fn xml_reject_stray_text_rejects_a_modeled_tag_hidden_in_skipped_content() {
        // The descendant readers search raw text, so a modeled tag
        // hidden in a comment, a processing instruction, or another
        // child would still be read as a value: the gate rejects
        // any occurrence in skipped content, markup or not.
        assert!(xml_reject_stray_text(
            "<!-- <arch>x86_64</arch> -->",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<foo><arch>x86_64</arch></foo>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<path project=\"p\" repository=\"r\"><arch>x86_64</arch></path>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<?pi <arch>x86_64</arch> ?>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<download url=\"https://example.com\"><arch>x86_64</arch></download>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<!-- <download url=\"https://example.com\"/> -->",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<foo><path project=\"p\" repository=\"r\"/></foo>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<!-- <archfilter>x86_64</archfilter> -->",
            "download",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<master url=\"https://example.com\"><pubkey>key</pubkey></master>",
            "download",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<foo><master url=\"https://example.com\"/></foo>",
            "download",
            "OBS project meta response"
        )
        .is_err());
        // Skipped content without a modeled tag still parses: a
        // plain comment, and an unmodeled child carrying neither a
        // modeled tag nor a section the readers would find.
        assert!(
            xml_reject_stray_text("<!-- note -->", "repository", "OBS project meta response")
                .is_ok()
        );
        assert!(xml_reject_stray_text(
            "<foo><bar>x</bar></foo>",
            "repository",
            "OBS project meta response"
        )
        .is_ok());
        assert!(xml_reject_stray_text(
            "<status><![CDATA[x]]></status>",
            "repository",
            "OBS project meta response"
        )
        .is_ok());
    }

    #[test]
    fn xml_reject_stray_text_rejects_a_modeled_tag_hidden_at_project_level() {
        // The project parser reads its modeled children with the
        // same descendant readers, so a modeled tag hidden in a
        // comment, a processing instruction, or another child would
        // still be read as a value: the gate rejects any occurrence
        // in skipped content, markup or not.
        assert!(xml_reject_stray_text(
            "<!-- <repository name=\"hidden\"><arch>x86_64</arch></repository> -->",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<foo><repository name=\"hidden\"/></foo>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<!-- <devel project=\"d:p\"/> -->",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<!-- <title>Hidden</title> -->",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<!-- <person userid=\"x\" role=\"maintainer\"/> -->",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<?pi <repository name=\"hidden\"/> ?>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        // Skipped content without a modeled tag still parses.
        assert!(xml_reject_stray_text(
            "<!-- note --><repository name=\"r\"/>",
            "project",
            "OBS project meta response"
        )
        .is_ok());
        assert!(xml_reject_stray_text(
            "<foo><bar>x</bar></foo>",
            "project",
            "OBS project meta response"
        )
        .is_ok());
    }

    #[test]
    fn xml_reject_stray_text_rejects_markup_inside_a_project_text_child() {
        // The readers return the child's text verbatim (entities
        // only), so a comment, processing instruction, nested tag,
        // or CDATA section inside a project text child would read
        // as the literal value.
        assert!(xml_reject_stray_text(
            "<title>See <b>x</b></title>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<title><![CDATA[Foo]]></title>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<title><![CDATA[</title>]]></title>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<title>x<!-- </title> --></title>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<description>x<?pi data?></description>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        // Plain text with entities still parses: only literal
        // markup is rejected.
        assert!(xml_reject_stray_text(
            "<title>Foo &amp; Bar</title>",
            "project",
            "OBS project meta response"
        )
        .is_ok());
        assert!(xml_reject_stray_text(
            "<description>plain text</description>",
            "project",
            "OBS project meta response"
        )
        .is_ok());
    }

    #[test]
    fn xml_reject_stray_text_accepts_comments_and_whitespace_at_project_level() {
        assert!(xml_reject_stray_text("", "project", "OBS project meta response").is_ok());
        assert!(xml_reject_stray_text(
            "\n  <title>Factory</title>\n  <!-- note -->\n  <repository name=\"standard\"/>\n",
            "project",
            "OBS project meta response"
        )
        .is_ok());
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
        // `xml_child_elements` and `xml_element_end`.
        assert!(xml_reject_stray_text("<!-->", "repository", "OBS project meta response").is_err());
        assert!(
            xml_reject_stray_text("<!--->", "repository", "OBS project meta response").is_err()
        );
        assert!(xml_reject_stray_text(
            "<arch>x86_64</arch><!-->",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<!-- never closed",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<?pi never closed",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<arch>x86_64</arch",
            "repository",
            "OBS project meta response"
        )
        .is_err());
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
        assert!(xml_reject_stray_text(
            "<path project=\"a\" repository=\"b\">junk</path>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<releasetarget project=\"a\" repository=\"b\">junk</releasetarget>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<hostsystem project=\"a\" repository=\"b\">junk</hostsystem>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<master url=\"https://example.com\">junk</master>",
            "download",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<devel project=\"a\">junk</devel>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<person userid=\"alice\" role=\"maintainer\">junk</person>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<group groupid=\"g\" role=\"maintainer\">junk</group>",
            "project",
            "OBS project meta response"
        )
        .is_err());
        // Whitespace alone inside one is not text.
        assert!(xml_reject_stray_text(
            "<path project=\"a\" repository=\"b\">  \n </path>",
            "repository",
            "OBS project meta response"
        )
        .is_ok());
        // A CDATA section or a nested element inside one is rejected
        // the same way.
        assert!(xml_reject_stray_text(
            "<path project=\"a\" repository=\"b\"><![CDATA[junk]]></path>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        assert!(xml_reject_stray_text(
            "<path project=\"a\" repository=\"b\"><b>junk</b></path>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
        // A modeled tag hidden in a comment inside one is still
        // rejected.
        assert!(xml_reject_stray_text(
            "<path project=\"a\" repository=\"b\"><!-- <arch>x</arch> --></path>",
            "repository",
            "OBS project meta response"
        )
        .is_err());
    }

    #[test]
    fn xml_reject_stray_text_rejects_a_modeled_tag_hidden_in_a_tag_attribute() {
        // A modeled tag hiding in an attribute value would still be
        // found by the descendant readers, so the gate checks every
        // child's tag span past its own name.
        assert!(xml_reject_stray_text(
            "<title foo='<repository name=\"x\"/>'>t</title>",
            "project",
            "OBS project meta response"
        )
        .is_err());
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
}
