//! OBS service state, service definitions, and the server-side
//! service trigger: [`ObsClient::service_state`] reads the run state
//! the server recorded in the directory listing,
//! [`ObsClient::list_services`] reads the stored `_service` text
//! as typed definitions, [`parse_service_defs`] parses a
//! `_service` text strictly for a submission judge, and
//! [`ObsClient::trigger_service`] triggers
//! a server-side run of the package's services. A service run is
//! otherwise triggered by a commit, never by this library. Wait and
//! merge are out under the Factory scope filter (design §4): each
//! exists only to drive server-side runs, which Factory declines.
//! The commit path is intended to reuse `service_state` as its
//! settlement read.

use super::DirectoryListing;
use super::DryRun;
use super::ObsClient;
use super::ServiceState;
use super::parse_status_code;
use super::parse_status_ok;
use super::tag_attr;
use crate::auth::OBS_CREDENTIALS_HINT;
use crate::debug::{format_body_preview, strip_terminal_controls};
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::valid_obs_name;
use crate::url::build_url;
use crate::xml::find_attr_raw;
use crate::xml::find_tag_end;
use crate::xml::xml_child_elements;
use crate::xml::xml_direct_comments;
use crate::xml::xml_element_span;
use crate::xml::xml_unescape;

/// A service definition from the stored `_service` file: one
/// `<service>` element, with its mode and parameters as stored.
/// Modes are plain strings, never an enum: a run mode the client
/// does not know is still a definition to report, not a parse
/// failure. (The server rejects unknown modes at upload with 400,
/// so no live round-trip covers one; the parse is unit-tested.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDef {
    /// The `name` attribute: the service binary, e.g.
    /// `download_url`.
    pub name: String,
    /// The `mode` attribute as stored (`manual`, `disabled`,
    /// `trylocal`, `buildtime`, `serveronly`, ...). `None` when
    /// the service carries no mode attribute: the default mode,
    /// which runs server-side, distinct from a stored empty
    /// mode (`Some("")`).
    pub mode: Option<String>,
    /// The `<param>` children, in file order.
    pub params: Vec<ServiceParam>,
    /// The HTML comments that are direct children of the
    /// `<service>` element, each converted to plain text, in file
    /// order. A comment whose
    /// text is empty after conversion is not listed: the field
    /// carries what a reader of the stored file would see, not
    /// the markup. At most 32 comments are kept per service and
    /// each is at most 4096 characters: comments are annotation,
    /// not structure, so the stored file cannot grow the typed
    /// view without bound.
    pub comments: Vec<String>,
}

/// One `<param>` of a service definition: its name and value,
/// verbatim from the stored file (an empty element is an empty
/// value, not a missing parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceParam {
    /// The `name` attribute of the parameter.
    pub name: String,
    /// The element text, unescaped.
    pub value: String,
}

/// Skip the miscellany that may precede a document's root element
/// or follow it: whitespace, comments (`<!-- ... -->`), processing
/// instructions (`<? ... ?>`, including the `<?xml` prolog), and a
/// DOCTYPE (`<!DOCTYPE ...>`). Returns `None` when a comment, PI, or
/// DOCTYPE never terminates: an unterminated header is a malformed
/// file, not an empty one. A DOCTYPE with a well-formed internal
/// subset (a `[...]` holding `>` characters, closed with `]` before the
/// root) is not skipped past — the file fails as malformed instead.
fn skip_document_misc(mut text: &str) -> Option<&str> {
    loop {
        text = text.trim_start();
        if let Some(after) = text.strip_prefix("<!--") {
            let end = after.find("-->")?;
            text = &after[end + 3..];
        } else if let Some(after) = text.strip_prefix("<?") {
            let end = after.find("?>")?;
            text = &after[end + 2..];
        } else if text.starts_with("<!DOCTYPE") {
            let after = &text["<!DOCTYPE".len()..];
            let first = after.chars().next()?;
            if !first.is_whitespace() {
                return Some(text);
            }
            // The DOCTYPE ends at the first `>` outside a quoted
            // literal: a `>` inside quotes is literal text.
            let mut quote: Option<char> = None;
            let mut end = None;
            for (at, ch) in after.char_indices() {
                match quote {
                    Some(q) if ch == q => quote = None,
                    Some(_) => {}
                    None if ch == '"' || ch == '\'' => quote = Some(ch),
                    None if ch == '>' => {
                        end = Some(at);
                        break;
                    }
                    None => {}
                }
            }
            text = &after[end? + 1..];
        } else {
            return Some(text);
        }
    }
}

/// The render width for a comment's HTML-to-text conversion, in
/// columns. Finite, so `html2text` never sizes an allocation or
/// arithmetic by `usize::MAX`; well above any realistic comment,
/// so prose and long words stay unwrapped in practice.
const COMMENT_RENDER_WIDTH: usize = 4096;

/// The most comments kept on one service definition, and the
/// most characters kept per comment. A stored `_service` file is
/// untrusted input, and comments are annotation, not structure:
/// beyond the count further comments are not listed, and a longer
/// comment is truncated to its head.
const MAX_SERVICE_COMMENTS: usize = 32;
const MAX_COMMENT_CHARS: usize = 4096;

/// Convert an HTML fragment to plain text: a comment in a stored
/// `_service` file is markup (a commented-out element, a prose
/// note), and the typed view carries its text, not the tags.
/// The render width is `COMMENT_RENDER_WIDTH`: the stored
/// payload is not terminal output, so a comment within the width
/// stays one line and a long word is never split. Link footnotes
/// are off
/// (`plain_no_decorate`): a comment naming a link keeps the link
/// text, not a footnote block. The output is otherwise
/// `html2text`'s plain text as rendered: links keep their text in
/// brackets, headings keep their `#`, lists keep their `*`. That
/// rendering is the defined conversion. HTML source whitespace
/// collapses: a comment's own line breaks do not survive, only
/// block structure produces lines. The result is trimmed. A
/// conversion failure yields no text and the comment is not
/// listed: the comment is annotation, not structure, so a failed
/// render never fails the parse. (The read itself cannot fail:
/// the input is an in-memory slice.)
fn html_to_plaintext(html: &str) -> String {
    let rendered = html2text::config::plain_no_decorate()
        .string_from_read(html.as_bytes(), COMMENT_RENDER_WIDTH)
        .unwrap_or_default();
    // Terminal control characters are stripped: comment text comes
    // from untrusted `_service` files, and the render is printed
    // raw to the terminal — an entity-decoded escape sequence
    // (`&#27;[2J`, `&#27;]0;title`) or carriage return must not
    // reach it. Newlines survive: they are the render's own line
    // structure.
    let trimmed = strip_terminal_controls(&rendered);
    let trimmed = trimmed.trim();
    if trimmed.chars().count() > MAX_COMMENT_CHARS {
        trimmed.chars().take(MAX_COMMENT_CHARS).collect()
    } else {
        trimmed.to_string()
    }
}

/// Parse a stored `_service` file into typed service definitions.
///
/// The parse follows the server's rule (`osc`'s
/// `Serviceinfo.read`): a service needs a `name` of at least three
/// characters with no `/`, and every parameter needs a `name`. The
/// mode is stored verbatim, including modes this client does not
/// know. Terminal control characters are stripped from the
/// name, the mode, and parameter names and values: the stored
/// file is untrusted input, and the typed values are printed raw
/// to the terminal. A `<link>` element is skipped, not parsed into
/// a service:
/// it names the project the definitions are inherited from. XML
/// comments, a prolog, and a DOCTYPE (without an internal subset)
/// around the root, and comments
/// and stray text outside a service, are ignored. A comment that
/// is a direct child of a service is converted to plain text
/// and listed on the definition: the stored file's commented-out
/// content is part of what a reader sees, so the typed view
/// carries its text, not the markup.
///
/// A malformed file is a fail-closed [`ErrorKind::ServerError`],
/// never a partial list: a caller that acted on half a `_service`
/// would run the wrong services.
pub(crate) fn parse_services(body: &str) -> Result<Vec<ServiceDef>, GeectlError> {
    let malformed = || {
        GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected OBS _service file: not a <services> document; received: {}",
                format_body_preview(body)
            ),
        )
    };
    // The prolog, comments, processing instructions, and a
    // DOCTYPE (without an internal subset) around the root are skipped: a stored file may carry a
    // header comment, and the parser reads the document, not just
    // the root element.
    let Some(root_doc) = skip_document_misc(body) else {
        return Err(malformed());
    };
    let body = root_doc.strip_prefix('<').ok_or_else(malformed)?;
    // The root element must be `<services>`: the tag name ends at
    // whitespace, `/`, or `>`.
    if !body.starts_with("services") {
        return Err(malformed());
    }
    let after_name = &body["services".len()..];
    let Some(first) = after_name.chars().next() else {
        return Err(malformed());
    };
    if !(first.is_whitespace() || first == '/' || first == '>') {
        return Err(malformed());
    }
    // The open tag ends at the first `>` outside a quoted attribute
    // value: an unterminated root is a malformed file, not an empty
    // list.
    let Some(end) = find_tag_end(after_name) else {
        return Err(malformed());
    };
    let open_tag = &after_name[..end];
    // A slash separated from `>` is not self-closing at the root.
    if open_tag.trim_end().ends_with('/') && !open_tag.ends_with('/') {
        return Err(malformed());
    }
    if open_tag.ends_with('/') {
        // Self-closing `<services/>`: the file exists and is empty.
        // Anything after the element must be whitespace, comments,
        // or PIs: a second root is a malformed file, not a second
        // list.
        let Some(trailing) = skip_document_misc(&after_name[end + 1..]) else {
            return Err(malformed());
        };
        if !trailing.is_empty() {
            return Err(malformed());
        }
        return Ok(Vec::new());
    }
    // The root boundary is the shared element walk's, not a
    // search for the close text: a `</services>` inside a
    // comment or a CDATA section is content, not the close,
    // and a nested element does not end the root early.
    let Some((close_start, elem_end)) = xml_element_span(root_doc, 0, "services") else {
        return Err(malformed());
    };
    let inner = &root_doc["<services".len() + end + 1..close_start];
    // Anything after the close must be whitespace, comments, or
    // PIs: a second root is a malformed file, not a second list.
    let Some(trailing) = skip_document_misc(&root_doc[elem_end..]) else {
        return Err(malformed());
    };
    if !trailing.is_empty() {
        return Err(malformed());
    }
    let mut services = Vec::new();
    // Non-service elements are skipped: the stored format carries
    // `<link>` alongside the services, and the view is defined over
    // services only. A malformed child (an unterminated element, a
    // stray closing tag) fails the whole parse.
    for element in xml_child_elements(inner, "service").map_err(|_| malformed())? {
        let Some(end) = find_tag_end(element) else {
            return Err(malformed());
        };
        let open_tag = &element[..end];
        let Some(name) =
            tag_attr(open_tag, "name").map(|value| strip_terminal_controls(&xml_unescape(&value)))
        else {
            return Err(malformed());
        };
        if name.chars().count() < 3 || name.contains('/') {
            return Err(malformed());
        }
        // The raw lookup, not `tag_attr`: that reader reads a
        // blank value as absent, but a stored `mode=""` is
        // `Some("")`, distinct from no mode attribute at all —
        // the same distinction the strict parse and
        // `ServiceDef::mode` carry. Unescaping and terminal
        // sanitization still apply to the stored value.
        let mode = find_attr_raw(open_tag, "mode")
            .map(|value| strip_terminal_controls(&xml_unescape(value)));
        let mut params = Vec::new();
        let mut comments = Vec::new();
        if !open_tag.trim_end().ends_with('/') {
            // The inner span ends at the element's own close
            // tag, whatever its exact spelling.
            let Some((close_start, _)) = xml_element_span(element, 0, "service") else {
                return Err(malformed());
            };
            let inner = &element[end + 1..close_start];
            for param in xml_child_elements(inner, "param").map_err(|_| malformed())? {
                let Some(param_end) = find_tag_end(param) else {
                    return Err(malformed());
                };
                let param_tag = &param[..param_end];
                let Some(param_name) = tag_attr(param_tag, "name")
                    .map(|value| strip_terminal_controls(&xml_unescape(&value)))
                else {
                    return Err(malformed());
                };
                let value = if param_tag.trim_end().ends_with('/') {
                    String::new()
                } else {
                    let Some((close_start, _)) = xml_element_span(param, 0, "param") else {
                        return Err(malformed());
                    };
                    let param_inner = &param[param_end + 1..close_start];
                    // The value is the text before the first child
                    // element, as in osc's read() (ElementTree
                    // .text): markup inside a parameter is not part
                    // of its value.
                    let text = match param_inner.find('<') {
                        Some(pos) => &param_inner[..pos],
                        None => param_inner,
                    };
                    strip_terminal_controls(&xml_unescape(text))
                };
                params.push(ServiceParam {
                    name: param_name,
                    value,
                });
            }
            // The direct-child comments of this service, in file
            // order, as plain text: a commented-out parameter is
            // still part of the stored definition a reader sees.
            for comment in xml_direct_comments(inner) {
                if comments.len() >= MAX_SERVICE_COMMENTS {
                    break;
                }
                let text = html_to_plaintext(comment);
                if !text.is_empty() {
                    comments.push(text);
                }
            }
        }
        services.push(ServiceDef {
            name,
            mode,
            params,
            comments,
        });
    }
    Ok(services)
}

/// Parse a `_service` file strictly, for a caller judging a
/// submission before it is filed: the typed definitions, or an
/// [`ErrorKind::InvalidInput`] naming the first construct that
/// makes the file unjudgeable. Never a partial list.
///
/// Tokenizing is `quick-xml`'s, configured strict (end names
/// checked, comments checked, no dangling `&`, no unmatched end
/// tags); the policy over its events is this function's. The
/// document is one unqualified `<services>` root whose element
/// children are plain `<service>` elements, each holding only
/// `<param>` elements, comments, processing instructions, and
/// whitespace. Processing instructions are ignored wherever
/// they stand — before, inside, or after the root — and an
/// unknown attribute on the root, a `<service>`, or a `<param>`
/// is accepted, validated like a judged one, and not carried:
/// neither can hide a mode from the caller. Anything else
/// is an error, never silently dropped: a `<link>` or other
/// non-`<service>` element, a namespace-qualified element or
/// attribute name (including an `xmlns` declaration, which
/// qualifies the names under it), a `<service>` or `<param>`
/// with a missing or empty `name`, a service name under three
/// characters or carrying `/`, `:` or whitespace, a duplicate
/// or unquoted attribute, an undefined entity, a DOCTYPE (its
/// entities could spell a mode the file does not plainly
/// carry), stray non-whitespace text outside a `<param>`, an
/// element inside a `<param>`, a second root, or a character
/// XML 1.0 does not carry, literal or entity-spelled in an
/// attribute value or parameter text. An XML declaration, when
/// present, names version 1.0 and UTF-8: the input is already
/// text, so a declaration claiming another version or encoding
/// misdescribes it.
///
/// The mode stays a plain string, unknown modes included, and
/// an absent `mode` attribute is `None`, distinct from
/// `mode=""`: which modes a submission may carry is the
/// caller's policy, and the absent mode (the server-side
/// default) must be visible to it. Attribute values and
/// parameter text are entity-resolved and end-of-line
/// normalized as XML defines; a value carrying terminal
/// control or bidirectional-format characters is refused
/// rather than stripped, so the typed view never silently
/// differs from the file. Direct-child comments of a service
/// are listed as in [`ObsClient::list_services`].
///
/// The stored-file read ([`ObsClient::list_services`]) keeps
/// its lenient parse: a stored file the server accepted is
/// reported as stored, `<link>` skipped. This parse is the
/// submission judge's, where a construct the judge cannot see
/// is a refusal, not a skip.
pub fn parse_service_defs(text: &str) -> Result<Vec<ServiceDef>, GeectlError> {
    fn malformed(reason: String) -> GeectlError {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("malformed _service file: {reason}"),
        )
    }
    // One name for an error message: bounded and stripped, since
    // the name comes from the untrusted file.
    fn echo(name: &str) -> String {
        let stripped = strip_terminal_controls(name);
        let truncated: String = stripped.chars().take(64).collect();
        format!("{truncated:?}")
    }
    // One parser diagnostic for an error message: bounded and
    // stripped like `echo`, since quick-xml formats the raw
    // expected/found names (and other file text) into its
    // errors — a bidi control in a mismatched closing tag
    // must not reach the terminal through the diagnostic.
    fn diagnostic(err: impl std::fmt::Display) -> String {
        let stripped = strip_terminal_controls(&err.to_string());
        stripped.chars().take(256).collect()
    }
    // A character XML 1.0 carries: the one predicate for the
    // literal input, a normalized attribute value (where a
    // character reference can spell what the literal check
    // cannot see), and a parameter entity reference.
    fn is_xml10_char(c: char) -> bool {
        matches!(c, '\t' | '\n' | '\r')
            || ('\u{20}'..='\u{d7ff}').contains(&c)
            || ('\u{e000}'..='\u{fffd}').contains(&c)
            || ('\u{10000}'..='\u{10ffff}').contains(&c)
    }
    // Checked over the whole input first, so a control
    // character in a comment or processing instruction refuses
    // like one in a value. One leading BOM is the encoding
    // signature, not content.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(bad) = text.chars().find(|c| !is_xml10_char(*c)) {
        return Err(malformed(format!(
            "character U+{:04X} is not an XML 1.0 character",
            bad as u32
        )));
    }
    // The attributes of one element, entity-resolved and
    // normalized by the library. A namespace-qualified or
    // malformed attribute name, a literal `<` in a value, an
    // undefined entity, a character XML 1.0 does not carry
    // (entity-spelled, since the literal check already ran),
    // and a control-carrying value are all errors, on an
    // attribute the caller ignores as much as on `name`/`mode`:
    // a broken attribute must not hide beside a judged one.
    fn attributes(
        start: &quick_xml::events::BytesStart<'_>,
        element: &str,
    ) -> Result<Vec<(String, String)>, GeectlError> {
        let mut attrs = Vec::new();
        for attr in start.attributes() {
            let attr = attr.map_err(|err| {
                malformed(format!("bad attribute on <{element}>: {}", diagnostic(err)))
            })?;
            let key = attr.key.as_ref();
            if key == "xmlns" || key.contains(':') {
                return Err(malformed(format!(
                    "namespace-qualified attribute {} on <{element}>",
                    echo(key)
                )));
            }
            let mut key_chars = key.chars();
            let key_ok = key_chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && key_chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
            if !key_ok {
                return Err(malformed(format!(
                    "malformed attribute name {} on <{element}>",
                    echo(key)
                )));
            }
            if attr.value.contains('<') {
                return Err(malformed(format!(
                    "attribute {} on <{element}> carries a literal '<'",
                    echo(key)
                )));
            }
            let value = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|err| {
                    malformed(format!(
                        "bad value of attribute {} on <{element}>: {}",
                        echo(key),
                        diagnostic(err)
                    ))
                })?
                .into_owned();
            if let Some(bad) = value.chars().find(|c| !is_xml10_char(*c)) {
                return Err(malformed(format!(
                    "attribute {} on <{element}> carries U+{:04X}, not an XML 1.0 character",
                    echo(key),
                    bad as u32
                )));
            }
            if strip_terminal_controls(&value) != value {
                return Err(malformed(format!(
                    "attribute {} on <{element}> carries control characters",
                    echo(key)
                )));
            }
            attrs.push((key.to_string(), value));
        }
        Ok(attrs)
    }
    fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
        attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
    // The service definition an element's attributes name, or
    // why they do not: the server's name rule (at least three
    // characters, no `/`), plus no `:` (the generated-file
    // separator `_service:<name>:<file>` would not name it
    // back) and no whitespace.
    fn service_def(attrs: &[(String, String)]) -> Result<ServiceDef, GeectlError> {
        let Some(name) = attr(attrs, "name").filter(|name| !name.is_empty()) else {
            return Err(malformed("a <service> carries no name".to_string()));
        };
        if name.chars().count() < 3
            || name.contains('/')
            || name.contains(':')
            || name.chars().any(char::is_whitespace)
        {
            return Err(malformed(format!(
                "service name {} is not a service name: at least three characters, no '/', ':' or whitespace",
                echo(name)
            )));
        }
        Ok(ServiceDef {
            name: name.to_string(),
            mode: attr(attrs, "mode").map(str::to_string),
            params: Vec::new(),
            comments: Vec::new(),
        })
    }
    fn param_name(attrs: &[(String, String)]) -> Result<String, GeectlError> {
        let Some(name) = attr(attrs, "name").filter(|name| !name.is_empty()) else {
            return Err(malformed("a <param> carries no name".to_string()));
        };
        if name.chars().any(char::is_whitespace) {
            return Err(malformed(format!(
                "parameter name {} carries whitespace",
                echo(name)
            )));
        }
        Ok(name.to_string())
    }

    #[derive(PartialEq)]
    enum State {
        BeforeRoot,
        InRoot,
        InService,
        InParam,
        AfterRoot,
    }
    // One start or empty element tag, judged against the state
    // it stands in.
    #[allow(clippy::too_many_arguments)]
    fn element(
        start: &quick_xml::events::BytesStart<'_>,
        empty: bool,
        state: &mut State,
        services: &mut Vec<ServiceDef>,
        current: &mut Option<ServiceDef>,
        param: &mut Option<ServiceParam>,
    ) -> Result<(), GeectlError> {
        let name_binding = start.name();
        let name = name_binding.as_ref();
        match state {
            State::BeforeRoot => {
                if name != "services" {
                    return Err(malformed(format!(
                        "the root element is <{}>, not <services>",
                        echo(name)
                    )));
                }
                attributes(start, name)?;
                *state = if empty {
                    State::AfterRoot
                } else {
                    State::InRoot
                };
            }
            State::InRoot => {
                if name != "service" {
                    return Err(malformed(format!(
                        "the root carries a <{}> element, not a plain <service>",
                        echo(name)
                    )));
                }
                let def = service_def(&attributes(start, name)?)?;
                if empty {
                    services.push(def);
                } else {
                    *current = Some(def);
                    *state = State::InService;
                }
            }
            State::InService => {
                if name != "param" {
                    return Err(malformed(format!(
                        "a <service> carries a <{}> element, not a plain <param>",
                        echo(name)
                    )));
                }
                let param_name = param_name(&attributes(start, name)?)?;
                if empty {
                    if let Some(def) = current.as_mut() {
                        def.params.push(ServiceParam {
                            name: param_name,
                            value: String::new(),
                        });
                    }
                } else {
                    *param = Some(ServiceParam {
                        name: param_name,
                        value: String::new(),
                    });
                    *state = State::InParam;
                }
            }
            State::InParam => {
                return Err(malformed(format!(
                    "a <param> carries a <{}> element: a parameter value is text",
                    echo(name)
                )));
            }
            State::AfterRoot => {
                return Err(malformed(format!(
                    "a <{}> element stands after the <services> root",
                    echo(name)
                )));
            }
        }
        Ok(())
    }
    let mut reader = quick_xml::reader::Reader::from_str(text);
    {
        let config = reader.config_mut();
        config.trim_text(false);
        config.check_end_names = true;
        config.check_comments = true;
        config.allow_dangling_amp = false;
        config.allow_unmatched_ends = false;
    }
    let mut state = State::BeforeRoot;
    let mut services: Vec<ServiceDef> = Vec::new();
    let mut current: Option<ServiceDef> = None;
    let mut param: Option<ServiceParam> = None;
    let mut seen_event = false;
    loop {
        let event = reader
            .read_event()
            .map_err(|err| malformed(format!("not well-formed XML: {}", diagnostic(err))))?;
        let first_event = !seen_event;
        seen_event = true;
        match event {
            quick_xml::events::Event::Eof => {
                return match state {
                    State::AfterRoot => Ok(services),
                    State::BeforeRoot => Err(malformed("no <services> root element".to_string())),
                    _ => Err(malformed(
                        "the document ends inside the <services> root".to_string(),
                    )),
                };
            }
            quick_xml::events::Event::Decl(decl) => {
                if !first_event {
                    return Err(malformed(
                        "an XML declaration stands away from the start of the file".to_string(),
                    ));
                }
                let version = decl.version().map_err(|err| {
                    malformed(format!("bad XML declaration: {}", diagnostic(err)))
                })?;
                if version != "1.0" {
                    return Err(malformed(format!(
                        "XML version {} is not supported: only 1.0",
                        echo(&version)
                    )));
                }
                if let Some(encoding) = decl.encoding() {
                    let encoding = encoding.map_err(|err| {
                        malformed(format!("bad XML declaration: {}", diagnostic(err)))
                    })?;
                    if !encoding.eq_ignore_ascii_case("UTF-8") {
                        return Err(malformed(format!(
                            "the XML declaration names encoding {}, not UTF-8",
                            echo(&encoding)
                        )));
                    }
                }
                if let Some(standalone) = decl.standalone() {
                    let standalone = standalone.map_err(|err| {
                        malformed(format!("bad XML declaration: {}", diagnostic(err)))
                    })?;
                    if standalone != "yes" && standalone != "no" {
                        return Err(malformed(format!(
                            "the XML declaration names standalone {}, not yes or no",
                            echo(&standalone)
                        )));
                    }
                }
            }
            quick_xml::events::Event::DocType(_) => {
                return Err(malformed(
                    "a DOCTYPE stands in the file: its entities could spell a mode the file does not plainly carry"
                        .to_string(),
                ));
            }
            quick_xml::events::Event::Comment(comment) => {
                if state == State::InService
                    && let Some(def) = current.as_mut()
                    && def.comments.len() < MAX_SERVICE_COMMENTS
                {
                    let text = html_to_plaintext(&comment.xml10_content());
                    if !text.is_empty() {
                        def.comments.push(text);
                    }
                }
            }
            quick_xml::events::Event::PI(pi) => {
                let content = pi.content();
                let target = content
                    .split(|c: char| c.is_whitespace())
                    .next()
                    .unwrap_or_default();
                if target.eq_ignore_ascii_case("xml") {
                    return Err(malformed(
                        "a processing instruction carries the reserved target \"xml\"".to_string(),
                    ));
                }
            }
            quick_xml::events::Event::Text(text_event) => {
                let content = text_event.xml10_content();
                if content.contains("]]>") {
                    return Err(malformed(
                        "character data carries ']]>' outside a CDATA section".to_string(),
                    ));
                }
                match state {
                    State::InParam => {
                        if let Some(param) = param.as_mut() {
                            param.value.push_str(&content);
                        }
                    }
                    _ if content
                        .chars()
                        .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) => {}
                    State::BeforeRoot | State::AfterRoot => {
                        return Err(malformed(
                            "character data stands outside the <services> root".to_string(),
                        ));
                    }
                    _ => {
                        return Err(malformed(
                            "stray character data stands where only elements belong".to_string(),
                        ));
                    }
                }
            }
            quick_xml::events::Event::CData(cdata) => {
                let content = cdata.xml10_content();
                match state {
                    State::InParam => {
                        if let Some(param) = param.as_mut() {
                            param.value.push_str(&content);
                        }
                    }
                    State::InRoot | State::InService
                        if content
                            .chars()
                            .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) => {}
                    State::BeforeRoot | State::AfterRoot => {
                        return Err(malformed(
                            "a CDATA section stands outside the <services> root".to_string(),
                        ));
                    }
                    _ => {
                        return Err(malformed(
                            "stray character data stands where only elements belong".to_string(),
                        ));
                    }
                }
            }
            quick_xml::events::Event::GeneralRef(reference) => {
                let spelled = format!("&{};", reference.xml10_content());
                let resolved = quick_xml::escape::unescape_with(&spelled, |entity| {
                    quick_xml::escape::resolve_xml_entity(entity)
                })
                .map_err(|err| {
                    malformed(format!(
                        "bad entity reference {}: {}",
                        echo(&spelled),
                        diagnostic(err)
                    ))
                })?;
                if resolved.chars().any(|c| !is_xml10_char(c)) {
                    return Err(malformed(format!(
                        "entity reference {} names a character XML 1.0 does not carry",
                        echo(&spelled)
                    )));
                }
                match state {
                    State::InParam => {
                        if let Some(param) = param.as_mut() {
                            param.value.push_str(&resolved);
                        }
                    }
                    State::InRoot | State::InService
                        if resolved
                            .chars()
                            .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) => {}
                    State::BeforeRoot | State::AfterRoot => {
                        return Err(malformed(
                            "an entity reference stands outside the <services> root".to_string(),
                        ));
                    }
                    _ => {
                        return Err(malformed(
                            "stray character data stands where only elements belong".to_string(),
                        ));
                    }
                }
            }
            quick_xml::events::Event::Start(start) => {
                element(
                    &start,
                    false,
                    &mut state,
                    &mut services,
                    &mut current,
                    &mut param,
                )?;
            }
            quick_xml::events::Event::Empty(start) => {
                element(
                    &start,
                    true,
                    &mut state,
                    &mut services,
                    &mut current,
                    &mut param,
                )?;
            }
            quick_xml::events::Event::End(end) => {
                let name = end.name().as_ref().to_string();
                match (&state, name.as_str()) {
                    (State::InRoot, "services") => state = State::AfterRoot,
                    (State::InService, "service") => {
                        if let Some(def) = current.take() {
                            services.push(def);
                        }
                        state = State::InRoot;
                    }
                    (State::InParam, "param") => {
                        if let Some(param) = param.take() {
                            if strip_terminal_controls(&param.value) != param.value {
                                return Err(malformed(format!(
                                    "parameter {} carries control characters",
                                    echo(&param.name)
                                )));
                            }
                            if let Some(def) = current.as_mut() {
                                def.params.push(param);
                            }
                        }
                        state = State::InService;
                    }
                    _ => {
                        return Err(malformed(format!(
                            "unexpected closing tag </{}>",
                            echo(&name)
                        )));
                    }
                }
            }
        }
    }
}

/// The accepted server-side service trigger: the server answered
/// `<status code="ok"/>` to the `runservice` POST. The trigger only
/// queues the run — the answer says the run was queued, not that it
/// finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTrigger {
    /// The service the trigger was for, when one was named.
    pub service: Option<String>,
    /// The status code from the server's answer (`"ok"`).
    pub code: String,
    /// Whether the trigger took the scmsync re-sync path: the
    /// package carries no `_service` file and is git-backed, so
    /// the run is a re-sync, not a service run. The re-sync
    /// records no service state, so its outcome is the
    /// `_scmsync.obsinfo` `commit:` line, not `service_state`.
    pub scmsync: bool,
    /// The defined services the server run does not execute:
    /// their stored mode (`manual`, `disabled`, `localonly`,
    /// `buildtime`) never runs server-side, so a queued trigger
    /// says nothing about them. Empty on the scmsync path.
    pub skipped: Vec<SkippedService>,
}

/// A defined service a server-side trigger does not run, with
/// the stored mode that keeps it off the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedService {
    /// The service name, as defined.
    pub name: String,
    /// The stored mode (`manual`, `disabled`, `localonly`, or
    /// `buildtime`).
    pub mode: String,
}

/// Whether a stored mode runs in a server-side service run: the
/// default mode, `trylocal`, and `serveronly` run on the server;
/// `manual`, `disabled`, and `localonly` run only locally, and
/// `buildtime` runs at build time. An unrecognised mode counts
/// as server-runnable: the server rejects unknown modes at
/// upload, so one in a stored file is not this client's call to
/// refuse.
fn server_runs_mode(mode: Option<&str>) -> bool {
    !matches!(
        mode,
        Some("manual" | "disabled" | "localonly" | "buildtime")
    )
}

/// How a service the server never runs is run instead, for the
/// refusal and warning text. `None` for a mode the server runs.
fn local_run_hint(mode: &str) -> Option<&'static str> {
    match mode {
        "manual" => Some(
            "run it locally in a checkout with `geectl --live local-build service-run --mode manualrun <directory>` and commit the generated files",
        ),
        "disabled" => Some(
            "run it locally in a checkout with `geectl --live local-build service-run --mode disabledrun <directory>` and commit the generated files",
        ),
        "localonly" => Some(
            "run it locally in a checkout with `geectl --live local-build service-run --mode localrun <directory>` and commit the generated files",
        ),
        "buildtime" => Some("it runs at build time; trigger a rebuild instead"),
        _ => None,
    }
}

/// The hints for every distinct non-server mode in `skipped`, in
/// first-seen order, joined for one remediation line.
fn skipped_hints(skipped: &[SkippedService]) -> String {
    let mut hints: Vec<&'static str> = Vec::new();
    for service in skipped {
        if let Some(hint) = local_run_hint(&service.mode)
            && !hints.contains(&hint)
        {
            hints.push(hint);
        }
    }
    hints.join("; ")
}

/// The skipped services as `name (mode)` pairs, comma-joined,
/// for the plan, warning, and refusal text.
fn skipped_list(skipped: &[SkippedService]) -> String {
    skipped
        .iter()
        .map(|service| format!("{} ({})", service.name, service.mode))
        .collect::<Vec<_>>()
        .join(", ")
}

impl ObsClient<'_> {
    /// The directory listing behind a service read: the
    /// authenticated `/source/` listing, except for `_project`,
    /// which the listing route cannot address — its access check
    /// looks up a Package row, and `_project` is not one — while
    /// the project-scoped endpoints resolve it via the project.
    /// Both reads carry the client's credentials.
    fn service_directory_listing(
        &self,
        project: &str,
        package: &str,
    ) -> Result<DirectoryListing, GeectlError> {
        if package == "_project" {
            self.authed_directory_listing(project, package, &[])
        } else {
            self.directory_listing(project, package, None, false)
        }
    }

    /// The `_service` file body behind `list_services`: the
    /// authenticated `cat`, except for `_project`, which the file
    /// route likewise cannot address (same Package lookup; the
    /// authed file endpoint resolves it via the project instead).
    fn service_file_body(&self, project: &str, package: &str) -> Result<String, GeectlError> {
        if package == "_project" {
            self.authed_cat(project, package, "_service")
        } else {
            self.cat(project, package, "_service", None)
        }
    }

    /// Read the service run state of package `package` in project
    /// `project`, from the directory listing. `Ok(None)` when the
    /// listing carries no `<serviceinfo>` (no run recorded). The
    /// read carries the client's credentials. A missing package
    /// is [`ErrorKind::NotFound`]; a listing with an unknown service
    /// code is a malformed response ([`ErrorKind::ServerError`]).
    ///
    /// The `_project` package reads the project's own service state
    /// through the authed source endpoints instead: the listing
    /// route cannot address `_project` at all. The live probe
    /// records what the instance returns rather than asserting a
    /// state.
    pub fn service_state(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<ServiceState>, GeectlError> {
        let listing = self.service_directory_listing(project, package)?;
        let state = listing.serviceinfo;
        match &state {
            Some(state) => self.debug.emit(&format!(
                "service_state {project}/{package}: {}",
                state.code
            )),
            None => self.debug.emit(&format!(
                "service_state {project}/{package}: no serviceinfo"
            )),
        }
        Ok(state)
    }

    /// Read the stored `_service` file of package `package` in
    /// project `project` as typed service definitions. `Ok(None)`
    /// when the package has no `_service` file; `Ok(Some(vec![]))`
    /// when the file exists and is empty. The read runs through the
    /// authenticated source endpoints. A missing package is
    /// [`ErrorKind::NotFound`]; a malformed `_service` is a
    /// fail-closed [`ErrorKind::ServerError`], never a partial list.
    ///
    /// The `_project` package's own `_service` file reads the same
    /// way: the public routes cannot address `_project` at all.
    pub fn list_services(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<Vec<ServiceDef>>, GeectlError> {
        self.list_services_via(false, project, package)
    }

    /// The `_service` definitions behind `trigger_service`'s
    /// `--service` validation: like [`ObsClient::list_services`],
    /// but the read uses the authenticated source endpoints when
    /// the client has credentials — a package that is not publicly
    /// readable 404s on the public path and would misreport as
    /// missing — and the public path otherwise.
    fn list_services_for_trigger(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<Vec<ServiceDef>>, GeectlError> {
        self.list_services_via(self.has_auth(), project, package)
    }

    /// The `_service` read shared by [`ObsClient::list_services`]
    /// and the trigger validation: the directory listing, then the
    /// file body when the listing carries a `_service` entry.
    /// `authed` selects the authenticated source endpoints over
    /// the public path.
    fn list_services_via(
        &self,
        authed: bool,
        project: &str,
        package: &str,
    ) -> Result<Option<Vec<ServiceDef>>, GeectlError> {
        let listing = if authed {
            self.authed_directory_listing(project, package, &[])?
        } else {
            self.service_directory_listing(project, package)?
        };
        if !listing.entries.iter().any(|entry| entry.name == "_service") {
            self.debug.emit(&format!(
                "list_services {project}/{package}: no _service file"
            ));
            return Ok(None);
        }
        let body = if authed {
            self.authed_cat(project, package, "_service")?
        } else {
            self.service_file_body(project, package)?
        };
        let services = parse_services(&body)?;
        self.debug.emit(&format!(
            "list_services {project}/{package}: {} service(s)",
            services.len()
        ));
        Ok(Some(services))
    }
    /// Whether `project`/`package` is git-backed (scmsync-managed):
    /// the package meta's `<scmsync>`, else the `_scmsync.obsinfo`
    /// `url` — the same detection [`ObsClient::package_scmsync`]
    /// offers. The meta read is authenticated (credentials are
    /// required); when the meta carries no `<scmsync>`, detection
    /// rests on the obsinfo fallback. A missing obsinfo reads as
    /// not git-backed; any other read error propagates.
    fn package_is_scmsync(&self, project: &str, package: &str) -> Result<bool, GeectlError> {
        let meta = self.package_meta(project, package)?;
        Ok(self
            .package_scmsync(meta.scmsync, project, package)?
            .is_some())
    }

    /// Trigger a server-side run of the services of package `package`
    /// in project `project` (`POST
    /// /source/<project>/<package>?cmd=runservice`) and return the
    /// server's `<status code>`. The trigger only queues the run:
    /// the server runs the services asynchronously, so success says
    /// the run was queued, not that it finished; the outcome is read
    /// with `service_state` — except on the scmsync path below, where
    /// the re-sync records no service state and the outcome is the
    /// `_scmsync.obsinfo` `commit:` line matching the pushed head.
    /// Requires credentials; without them the
    /// call fails loudly before any mutation — live, the credentials
    /// check runs before the `_service` check, so a live trigger
    /// without credentials fails closed with MissingCredentials
    /// (exit 51) instead of reporting the stored file as not
    /// found. In dry-run the
    /// trigger is recorded in the plan and nothing is triggered,
    /// and the result is `None`.
    ///
    /// The server runs the package's server-runnable services:
    /// there is no per-service server-side run. `service`, when given, names the
    /// service the trigger is for: the name must be defined in the
    /// package's stored `_service` — a name that is not is a
    /// fail-closed [`ErrorKind::NotFound`], before any POST — but it
    /// does not narrow the run. Only the server-runnable modes run
    /// (default, `trylocal`, `serveronly`): a named service whose
    /// stored mode never runs on the server (`manual`, `disabled`,
    /// `localonly`, `buildtime`) refuses locally with the local-run
    /// hint, before any POST, and so does a package with no
    /// server-runnable service at all — the server answers those
    /// with a bare 404. A mixed package triggers the server-side
    /// services and reports the rest in
    /// [`ServiceTrigger::skipped`]; the dry-run plan names them
    /// too. A
    /// package with no `_service` file is likewise
    /// [`ErrorKind::NotFound`]: the server has nothing to run —
    /// unless the package is git-backed (scmsync-managed): the
    /// backend routes runservice to the scmsync re-sync for such a
    /// package, so the trigger queues the re-sync instead. That is
    /// the sync mechanism for the git flow: native scmsync never
    /// re-syncs on its own (no polling, webhook-driven only), so
    /// the trigger is how an agent forces the sync after a merge.
    /// The re-sync records no service state: `service_state` stays
    /// empty for such a package, so the outcome is the obsinfo
    /// `commit:` line, not `service_state`.
    /// A missing package is [`ErrorKind::NotFound`]; any other server
    /// refusal is the transport's error, never success. The
    /// `_service` check runs before the dry-run guard, so a dry-run
    /// trigger for a package with no `_service` file, or with a
    /// mistyped service, fails instead of reporting a clean plan;
    /// the check reads the stored file through the authenticated
    /// endpoints when the client has credentials.
    /// A read error fails the plan, dry-run and live alike — the
    /// read cannot tell a hidden package from a missing one, and a
    /// plan must not promise a trigger the live path refuses. A
    /// stored `_service` that cannot be parsed fails the plan,
    /// dry-run and live alike, with [`ErrorKind::ServerError`]
    /// before any POST.
    ///
    /// The `_project` package is rejected: the server's `runservice`
    /// behaviour on a project's own services is untested.
    ///
    /// An agent triggers the services of the package it just changed
    /// so the server re-runs them without waiting for a commit.
    pub fn trigger_service(
        &self,
        project: &str,
        package: &str,
        service: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<ServiceTrigger>, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        if package == "_project" {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "cannot trigger services for _project: the server's runservice behaviour on a project's own services is untested",
            ));
        }
        if let Some(service) = service
            && (service.chars().count() < 3 || service.contains('/'))
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid service name: {service:?}"),
            ));
        }
        // Live only: credentials first, so a hidden package's public 404 cannot mask the missing credentials.
        if !dry_run.enabled() && !self.has_auth() {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                format!("cannot trigger services without OBS credentials {OBS_CREDENTIALS_HINT}"),
            ));
        }
        // The `_service` check runs before the dry-run guard, so a missing file, a mistyped name, or an unreadable file fails the plan, like live.
        // Whether the trigger took the scmsync re-sync path (no
        // `_service` file, git-backed package): the outcome read
        // differs there, so the trigger carries it.
        let mut scmsync_path = false;
        let mut skipped: Vec<SkippedService> = Vec::new();
        match self.list_services_for_trigger(project, package) {
            Ok(None) => {
                // No `_service` file. The backend routes runservice
                // to the scmsync re-sync for a git-backed package
                // (runservice_obsscm), so such a package is
                // triggerable without services — that is the sync
                // mechanism for the git flow. A plain package still
                // refuses: the server has nothing to run. A named
                // service never takes this path: there are no
                // services to name on a package without a file.
                // A read error fails closed in dry-run too, like
                // the `_service` check above and like live: the
                // plan must not promise a trigger the live path
                // refuses.
                let scmsync = if service.is_none() {
                    self.package_is_scmsync(project, package)?
                } else {
                    // A named service never takes this path: there
                    // are no services to name on a package without
                    // a file, so the check is not even read.
                    false
                };
                scmsync_path = scmsync;
                if !scmsync {
                    return Err(GeectlError::new(
                        ErrorKind::NotFound,
                        format!("package {project}/{package} has no _service file"),
                    ));
                }
            }
            Ok(Some(services)) => {
                if let Some(service) = service {
                    // Duplicate names decide the same way in any
                    // element order: one non-server definition of
                    // the named service refuses.
                    let named_defs: Vec<&ServiceDef> = services
                        .iter()
                        .filter(|defined| defined.name == service)
                        .collect();
                    if named_defs.is_empty() {
                        return Err(GeectlError::new(
                            ErrorKind::NotFound,
                            format!("service {service} is not defined in {project}/{package}"),
                        ));
                    }
                    if let Some(defined) = named_defs
                        .iter()
                        .find(|defined| !server_runs_mode(defined.mode.as_deref()))
                    {
                        let named = vec![SkippedService {
                            name: defined.name.clone(),
                            mode: defined.mode.clone().unwrap_or_default(),
                        }];
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "service {service} in {project}/{package} has mode {} and never runs on the server",
                                defined.mode.as_deref().unwrap_or_default()
                            ),
                        )
                        .with_remediation(skipped_hints(&named)));
                    }
                }
                skipped = services
                    .iter()
                    .filter(|defined| !server_runs_mode(defined.mode.as_deref()))
                    .map(|defined| SkippedService {
                        name: defined.name.clone(),
                        mode: defined.mode.clone().unwrap_or_default(),
                    })
                    .collect();
                if skipped.len() == services.len() {
                    // Nothing the server can run: posting would
                    // earn the server's bare 404. Refuse locally
                    // with the path that does run them.
                    let (context, remediation) = if services.is_empty() {
                        (
                            format!("package {project}/{package} defines no services"),
                            "define a service in the package's _service file, or remove the file"
                                .to_string(),
                        )
                    } else {
                        (
                            format!(
                                "package {project}/{package} has no service the server can run: {}",
                                skipped_list(&skipped)
                            ),
                            skipped_hints(&skipped),
                        )
                    };
                    return Err(GeectlError::new(ErrorKind::InvalidInput, context)
                        .with_remediation(remediation));
                }
            }
            Err(err) => return Err(err),
        }
        let mut action = match service {
            Some(service) => {
                format!("trigger services for {project}/{package} (service {service})")
            }
            None => format!("trigger services for {project}/{package}"),
        };
        if !skipped.is_empty() {
            action.push_str(&format!(
                "; skipped (never run on the server): {}",
                skipped_list(&skipped)
            ));
        }
        if !dry_run.allow(&action) {
            return Ok(None);
        }
        let url = build_url(
            &self.base,
            &["source", project, package],
            &[("cmd", "runservice")],
        );
        let body = self.http.post(&url, "", &self.credentials)?;
        if !parse_status_ok(&body) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS runservice response for package {project}/{package}"),
            ));
        }
        self.debug.emit(&format!(
            "trigger_service {project}/{package}: ok{}",
            service
                .map(|name| format!(" (service {name})"))
                .unwrap_or_default()
        ));
        Ok(Some(ServiceTrigger {
            service: service.map(str::to_string),
            code: parse_status_code(&body)
                .expect("the status answer parsed ok, so it carries a code"),
            scmsync: scmsync_path,
            skipped,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debug::Debug;
    use crate::obs::ServiceCode;
    use crate::obs::test_support::{FakeHttp, basic_credentials};
    use std::sync::{Arc, Mutex};

    const DIRECTORY_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory/foo";
    const SERVICE_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory/foo/_service";
    const AUTHED_DIRECTORY_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory/foo";
    const AUTHED_SERVICE_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_service";
    const PROJECT_DIRECTORY_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory/_project";
    const PROJECT_SERVICE_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Factory/_project/_service";

    /// A directory listing carrying `_service`, plus `service_body`
    /// as the stored file when present.
    fn fake_with(dir_body: &str, service_body: Option<&str>) -> FakeHttp {
        let http = FakeHttp::new().with_get(DIRECTORY_URL, dir_body);
        match service_body {
            Some(body) => http.with_get(SERVICE_URL, body),
            None => http,
        }
    }

    /// The authed twin of `fake_with`: the directory listing and
    /// stored file behind the authenticated source endpoints.
    fn fake_with_authed(dir_body: &str, service_body: Option<&str>) -> FakeHttp {
        let http = FakeHttp::new().with_get(AUTHED_DIRECTORY_URL, dir_body);
        match service_body {
            Some(body) => http.with_get(AUTHED_SERVICE_URL, body),
            None => http,
        }
    }

    fn captured_lines(lines: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        lines.lock().unwrap().clone()
    }

    /// Mixed modes (manual, disabled, trylocal, buildtime, default,
    /// serveronly), parameters preserved verbatim including empty
    /// values and an entity.
    const SV_MIXED_ALL: &str = r#"<services>
  <service name="download_url" mode="manual">
    <param name="host">example.com</param>
    <param name="protocol">https</param>
    <param name="query">a&amp;b</param>
  </service>
  <service name="set_version" mode="trylocal">
    <param name="file">version.txt</param>
    <param name="empty"></param>
    <param name="blank"/>
  </service>
  <service name="tar_scm" mode="disabled"/>
  <service name="obs_scm" mode="buildtime">
    <param name="url">https://example.com/repo.git</param>
  </service>
  <service name="format_spec_file">
    <param name="files">*.spec</param>
  </service>
  <service name="run_source_validator" mode="serveronly"/>
</services>
"#;

    /// A mode the client does not know: stored verbatim, never a
    /// parse failure.
    const SV_UNKNOWN_MODE: &str = r#"<services>
  <service name="download_url" mode="bogus-mode">
    <param name="host">example.com</param>
  </service>
</services>
"#;

    /// A project-level `_service`: the `<link>` names the project
    /// the definitions are inherited from and is not a service.
    const SV_PROJECT_LINK: &str = r#"<services>
  <link project="openSUSE:Factory"/>
  <service name="download_url" mode="manual">
    <param name="host">example.com</param>
  </service>
</services>
"#;

    /// The `osc` invalid-`_service` fixture
    /// (`behave/fixtures/pac/_service-set_version-invalid`): the
    /// file is well-formed XML and parses cleanly — its "invalid"
    /// is execution-time (`set_version` cannot read a file named
    /// `invalid`), so the typed view returns the definition and the
    /// fail-closed case is the malformed fixtures below, not this
    /// one. Exact bytes from the fixture.
    const SV_INVALID_OSC: &str = "<services>\n  <service name=\"set_version\" mode=\"manual\">\n    <param name=\"fromfile\">invalid</param>\n  </service>\n</services>\n";

    /// An XML prolog, comments, and stray text around valid
    /// services: ignored, valid parse.
    const SV_PROLOG_COMMENT: &str = r#"<?xml version="1.0"?>
<services>
  <!-- a comment -->
  stray text
  <service name="download_url" mode="manual">
    <param name="host">example.com</param>
  </service>
  <!-- another -->
</services>
"#;

    /// A comment inside a service element, carrying a commented-out
    /// parameter: its text is listed on the service, valid parse.
    /// Mirrors the spec-cleaner
    /// `_service` file, where `obs_scm` carries
    /// `<!-- <param name="changesgenerate">enable</param> -->`.
    const SV_COMMENT_IN_SERVICE: &str = r#"<services>
  <service name="obs_scm" mode="manual">
    <param name="url">https://github.com/openSUSE/spec-cleaner.git</param>
    <param name="scm">git</param>
    <!-- <param name="changesgenerate">enable</param> -->
    <param name="versionformat">@PARENT_TAG@+git.%h</param>
  </service>
</services>
"#;

    /// A directory listing with a `_service` entry, no serviceinfo.
    const DIR_WITH_SERVICE: &str = r#"<directory name="foo"><entry name="_service" md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" size="1" mtime="1"/><entry name="foo.spec" md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" size="2" mtime="1"/></directory>"#;

    /// A directory listing with no `_service` entry and no
    /// serviceinfo.
    const DIR_NO_SERVICE: &str = r#"<directory name="foo"><entry name="foo.spec" md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" size="2" mtime="1"/></directory>"#;

    fn dir_with_serviceinfo(serviceinfo: &str) -> String {
        format!(
            r#"<directory name="foo"><entry name="foo.spec" md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" size="2" mtime="1"/>{serviceinfo}</directory>"#
        )
    }

    #[test]
    fn mixed_modes_parse_with_params_verbatim() {
        let services = parse_services(SV_MIXED_ALL).unwrap();
        assert_eq!(services.len(), 6);
        assert_eq!(services[0].name, "download_url");
        assert_eq!(services[0].mode.as_deref(), Some("manual"));
        assert_eq!(
            services[0].params,
            vec![
                ServiceParam {
                    name: "host".to_string(),
                    value: "example.com".to_string(),
                },
                ServiceParam {
                    name: "protocol".to_string(),
                    value: "https".to_string(),
                },
                ServiceParam {
                    name: "query".to_string(),
                    value: "a&b".to_string(),
                },
            ]
        );
        assert_eq!(services[1].name, "set_version");
        assert_eq!(services[1].mode.as_deref(), Some("trylocal"));
        assert_eq!(services[1].params[0].value, "version.txt");
        assert_eq!(services[1].params[1].value, "");
        assert_eq!(services[1].params[2].value, "");
        assert_eq!(services[2].name, "tar_scm");
        assert_eq!(services[2].mode.as_deref(), Some("disabled"));
        assert!(services[2].params.is_empty());
        assert_eq!(services[3].mode.as_deref(), Some("buildtime"));
        // No mode attribute: the default mode, absent, not empty.
        assert_eq!(services[4].name, "format_spec_file");
        assert_eq!(services[4].mode, None);
        assert_eq!(services[5].mode.as_deref(), Some("serveronly"));
    }

    #[test]
    fn param_value_is_text_before_the_first_child() {
        // osc's read() takes ElementTree .text: markup inside a
        // parameter is not part of its value.
        let services = parse_services(
            "<services><service name=\"download_url\"><param name=\"x\">a<b/>b</param><param name=\"y\"><b/></param></service></services>",
        )
        .unwrap();
        assert_eq!(services[0].params[0].value, "a");
        assert_eq!(services[0].params[1].value, "");
    }

    #[test]
    fn service_param_with_bare_lt_in_value_parses() {
        // A bare `<` in a parameter value is text, not a tag:
        // the file parses (the value itself is the text before
        // the first `<`, by the pre-existing rule).
        let services = parse_services(
            "<services><service name=\"download_url\" mode=\"manual\"><param name=\"x\">a < b</param></service></services>",
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].params.len(), 1);
        assert_eq!(services[0].params[0].value, "a ");
        // Same for `<` followed by a digit: it is text, not a tag.
        let services = parse_services(
            "<services><service name=\"download_url\" mode=\"manual\"><param name=\"x\">a <2 b</param></service></services>",
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].params.len(), 1);
        assert_eq!(services[0].params[0].value, "a ");
        // Same for `<` starting a tag-like span with no `>` of its
        // own: it is text, not a tag.
        let services = parse_services(
            "<services><service name=\"download_url\" mode=\"manual\"><param name=\"x\">a <b c</param></service></services>",
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].params.len(), 1);
        assert_eq!(services[0].params[0].value, "a ");
    }

    #[test]
    fn stored_empty_mode_is_distinct_from_absent() {
        // The stored-file read carries the same distinction as
        // the strict parse: `mode=""` is `Some("")`, no mode
        // attribute is `None`, and a whitespace mode is stored
        // as spelled — none of them collapses into another.
        let services = parse_services(
            "<services><service name=\"download_url\" mode=\"\"/><service name=\"set_version\"/><service name=\"tar_scm\" mode=\" \"/></services>",
        )
        .unwrap();
        assert_eq!(services[0].mode.as_deref(), Some(""));
        assert_eq!(services[1].mode, None);
        assert_eq!(services[2].mode.as_deref(), Some(" "));
        // Unescaping and terminal sanitization still apply to
        // the raw value.
        let services = parse_services(
            r#"<services><service name="download_url" mode="man&#7;ual"/></services>"#,
        )
        .unwrap();
        assert_eq!(services[0].mode.as_deref(), Some("manual"));
    }

    #[test]
    fn unknown_mode_is_stored_verbatim() {
        let services = parse_services(SV_UNKNOWN_MODE).unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].mode.as_deref(), Some("bogus-mode"));
    }

    #[test]
    fn project_link_is_skipped_not_a_service() {
        let services = parse_services(SV_PROJECT_LINK).unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "download_url");
    }

    #[test]
    fn osc_invalid_fixture_parses_cleanly() {
        // The fixture's "invalid" is a runtime failure (the service
        // cannot read the file named `invalid`), not a parse failure.
        let services = parse_services(SV_INVALID_OSC).unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "set_version");
        assert_eq!(services[0].mode.as_deref(), Some("manual"));
        assert_eq!(
            services[0].params,
            vec![ServiceParam {
                name: "fromfile".to_string(),
                value: "invalid".to_string(),
            }]
        );
    }

    #[test]
    fn empty_services_is_an_empty_list() {
        assert_eq!(parse_services("<services/>").unwrap(), Vec::new());
        assert_eq!(parse_services("<services></services>").unwrap(), Vec::new());
    }

    #[test]
    fn comments_and_pis_outside_the_root_are_ignored() {
        // A header comment before the root, a prolog plus a comment,
        // a DOCTYPE, and a trailing comment after the close: all
        // ignored, valid parse.
        for body in [
            "<!-- a header comment --><services><service name=\"download_url\" mode=\"manual\"/></services>",
            "<?xml version=\"1.0\" ?><!-- c --><services><service name=\"download_url\" mode=\"manual\"/></services>",
            "<services><service name=\"download_url\" mode=\"manual\"/></services><!-- done -->",
            "<!DOCTYPE services><services><service name=\"download_url\" mode=\"manual\"/></services>",
        ] {
            let services = parse_services(body).unwrap();
            assert_eq!(services.len(), 1);
            assert_eq!(services[0].name, "download_url");
        }
        // An unterminated comment before the root is malformed, not
        // an empty list.
        assert_eq!(
            parse_services("<!-- never closed <services/>")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
    }

    #[test]
    fn prolog_comments_and_stray_text_are_ignored() {
        let services = parse_services(SV_PROLOG_COMMENT).unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "download_url");
    }

    #[test]
    fn comment_inside_a_service_becomes_plaintext() {
        // The commented-out parameter is not a parameter: the
        // service parses with the three live parameters only, and
        // the comment's text is listed on the service.
        // `html2text` renders the commented-out element as its
        // text content: the element name and attributes are markup,
        // not text.
        let services = parse_services(SV_COMMENT_IN_SERVICE).unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "obs_scm");
        assert_eq!(services[0].mode.as_deref(), Some("manual"));
        assert_eq!(
            services[0].params,
            vec![
                ServiceParam {
                    name: "url".to_string(),
                    value: "https://github.com/openSUSE/spec-cleaner.git".to_string(),
                },
                ServiceParam {
                    name: "scm".to_string(),
                    value: "git".to_string(),
                },
                ServiceParam {
                    name: "versionformat".to_string(),
                    value: "@PARENT_TAG@+git.%h".to_string(),
                },
            ]
        );
        assert_eq!(services[0].comments, vec!["enable".to_string()]);
    }

    #[test]
    fn comment_only_content_and_comment_before_the_root_parse() {
        // A file carrying only comments besides the services, a
        // service carrying only a comment (its text is listed on
        // the service), and a comment before the root element
        // (listed nowhere): all parse normally.
        let services = parse_services("<services><!-- only a comment --></services>").unwrap();
        assert!(services.is_empty());
        let services = parse_services(
            "<services><service name=\"download_url\" mode=\"manual\"><!-- only a comment --></service></services>",
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "download_url");
        assert!(services[0].params.is_empty());
        assert_eq!(services[0].comments, vec!["only a comment".to_string()]);
        let services = parse_services(
            "<!-- <service name=\"download_url\" mode=\"manual\"/> --><services><service name=\"download_url\" mode=\"manual\"/></services>",
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "download_url");
    }

    #[test]
    fn comment_html_converts_to_plaintext() {
        // Prose markup becomes its text; an empty comment and a
        // comment carrying only markup with no text are not listed;
        // several comments keep file order.
        let services = parse_services(
            r#"<services><service name="download_url" mode="manual"><!-- <p>Generated by foo</p> --><!----><!-- <br/> --><!-- second note --></service></services>"#,
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(
            services[0].comments,
            vec!["Generated by foo".to_string(), "second note".to_string()]
        );
    }

    #[test]
    fn comment_count_and_length_are_capped() {
        // Forty comments on one service: only the first 32 are
        // kept, in file order.
        let mut body = String::from("<services><service name=\"download_url\" mode=\"manual\">");
        for i in 0..40 {
            body.push_str(&format!("<!-- note {i} -->"));
        }
        body.push_str("</service></services>");
        let services = parse_services(&body).unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].comments.len(), 32);
        assert_eq!(services[0].comments[0], "note 0");
        assert_eq!(services[0].comments[31], "note 31");
        // A comment longer than the cap is truncated to its head,
        // not dropped.
        let long = "x".repeat(5000);
        let body = format!(
            "<services><service name=\"download_url\" mode=\"manual\"><!-- {long} --></service></services>"
        );
        let services = parse_services(&body).unwrap();
        assert_eq!(services[0].comments.len(), 1);
        assert_eq!(services[0].comments[0].chars().count(), 4096);
        assert!(services[0].comments[0].chars().all(|c| c == 'x'));
    }

    #[test]
    fn comment_terminal_escapes_are_stripped() {
        // End to end: the stored comment carries no terminal
        // control characters. The filter itself is pinned
        // directly by `strip_terminal_controls_removes_escapes_and_bidi_marks`.
        let services = parse_services(
            r#"<services><service name="download_url" mode="manual"><!-- &#27;[2J&#27;]0;title&#7; --></service></services>"#,
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].comments, vec!["[2J]0;title".to_string()]);
        assert!(services[0].comments[0].chars().all(|c| !c.is_control()));
        let services = parse_services(
            r#"<services><service name="download_url" mode="manual"><!-- line one&#13;line two --></service></services>"#,
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].comments.len(), 1);
        assert!(!services[0].comments[0].contains('\r'));
        assert!(services[0].comments[0].contains("line one"));
        assert!(services[0].comments[0].contains("line two"));
    }

    #[test]
    fn service_names_modes_and_params_have_no_terminal_controls() {
        // The same untrusted file's other fields reach the
        // terminal raw through the service table, so the strip
        // covers the name, the mode, and parameter names and
        // values, not just comments.
        let services = parse_services(
            r#"<services><service name="a&#27;[2Jbc" mode="man&#7;ual"><param name="ho&#27;st">a&#27;[2Jb</param></service></services>"#,
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "abc");
        assert_eq!(services[0].mode.as_deref(), Some("manual"));
        assert_eq!(services[0].params.len(), 1);
        assert_eq!(services[0].params[0].name, "hot");
        assert_eq!(services[0].params[0].value, "ab");
        assert!(
            services[0]
                .params
                .iter()
                .flat_map(|p| p.name.chars().chain(p.value.chars()))
                .all(|c| !c.is_control())
        );
    }

    #[test]
    fn long_comments_are_stored_unwrapped() {
        // The stored payload is not terminal output: a comment
        // longer than eighty columns keeps its line, and a long
        // unbroken word is never split.
        let long_word = "w".repeat(100);
        let body = format!(
            "<services><service name=\"download_url\" mode=\"manual\"><!-- This is a very long prose comment that keeps going well past eighty columns so that any wrapping at terminal width becomes visible in the stored text --><!-- {long_word} --></service></services>"
        );
        let services = parse_services(&body).unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].comments.len(), 2);
        assert!(!services[0].comments[0].contains('\n'));
        assert!(services[0].comments[0].starts_with("This is a very long prose comment"));
        assert_eq!(services[0].comments[1], long_word);
    }

    #[test]
    fn comment_rich_markup_renders_at_a_finite_width() {
        // A table, preformatted text, nested lists, and a
        // blockquote render without the unbounded-width
        // allocation: the conversion is bounded, and the content
        // still comes through as text.
        let services = parse_services(
            r#"<services><service name="download_url" mode="manual"><!-- <table><tr><td>alpha</td><td>beta</td></tr></table> --><!-- <pre>line1
line2</pre> --><!-- <ul><li>one<ul><li>inner</li></ul></li><li>two</li></ul> --><!-- <blockquote>quoted</blockquote> --></service></services>"#,
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].comments.len(), 4);
        assert!(services[0].comments[0].contains("alpha"));
        assert!(services[0].comments[0].contains("beta"));
        assert!(services[0].comments[1].contains("line1"));
        assert!(services[0].comments[1].contains("line2"));
        assert!(services[0].comments[2].contains("one"));
        assert!(services[0].comments[2].contains("inner"));
        assert!(services[0].comments[2].contains("two"));
        assert!(services[0].comments[3].contains("quoted"));
    }

    #[test]
    fn comment_prose_wraps_within_the_finite_width() {
        // Prose longer than the render width wraps: the stored
        // text carries a newline, which an unbounded width would
        // not produce. The length cap keeps the first 4096
        // characters, so the wrap must land inside them.
        let prose = "word ".repeat(1600);
        let body = format!(
            "<services><service name=\"download_url\" mode=\"manual\"><!-- {prose} --></service></services>"
        );
        let services = parse_services(&body).unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].comments.len(), 1);
        assert!(services[0].comments[0].contains('\n'));
    }

    #[test]
    fn comment_links_keep_text_without_footnotes() {
        // A link in a comment keeps its text, not a footnote
        // block appended to the stored comment.
        let services = parse_services(
            r#"<services><service name="download_url" mode="manual"><!-- see <a href="https://example.com/x">docs</a> for details --></service></services>"#,
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(
            services[0].comments,
            vec!["see [docs] for details".to_string()]
        );
    }

    #[test]
    fn cdata_sections_do_not_fail_the_parse() {
        // A CDATA section inside a service is character data, not
        // a comment: a `>` or `<!--` inside it must not fail the
        // file, and its content is not listed as a comment.
        let services = parse_services(
            r#"<services><service name="download_url" mode="manual"><![CDATA[ a > <!-- ]]><param name="host">example.com</param></service></services>"#,
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].params.len(), 1);
        assert!(services[0].comments.is_empty());
    }

    #[test]
    fn comments_nested_in_children_are_not_service_comments() {
        // A comment inside a parameter, or inside another child
        // element, belongs to that element: only direct-child
        // comments are listed on the service.
        let services = parse_services(
            r#"<services><service name="download_url" mode="manual"><param name="x">v<!-- inner note --></param><extra><!-- deep note --></extra><!-- direct note --></service></services>"#,
        )
        .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].params.len(), 1);
        assert_eq!(services[0].params[0].name, "x");
        assert_eq!(services[0].params[0].value, "v");
        assert_eq!(services[0].comments, vec!["direct note".to_string()]);
    }

    #[test]
    fn malformed_services_fail_closed() {
        // Unterminated root.
        assert_eq!(
            parse_services("<services><service name=\"download_url\" mode=\"manual\">")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        // Unclosed <service>: the close tag never arrives.
        assert_eq!(
            parse_services("<services><service name=\"download_url\" mode=\"manual\"></services>")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        // A service without a name.
        assert_eq!(
            parse_services("<services><service mode=\"manual\"/></services>")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        // A service name with a slash.
        assert_eq!(
            parse_services("<services><service name=\"bad/name\" mode=\"manual\"/></services>")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        // A service name under three characters.
        assert_eq!(
            parse_services("<services><service name=\"ab\" mode=\"manual\"/></services>")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        // A parameter without a name.
        assert_eq!(
            parse_services(
                "<services><service name=\"download_url\"><param>value</param></service></services>"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::ServerError
        );
        // Not a <services> document at all.
        assert_eq!(
            parse_services("<notservices/>").unwrap_err().kind(),
            ErrorKind::ServerError
        );
        assert_eq!(
            parse_services("").unwrap_err().kind(),
            ErrorKind::ServerError
        );
        // A second root after the close.
        assert_eq!(
            parse_services("<services/><services/>").unwrap_err().kind(),
            ErrorKind::ServerError
        );
        // A slash separated from `>` is not self-closing at the root.
        assert_eq!(
            parse_services("<services / >").unwrap_err().kind(),
            ErrorKind::ServerError
        );
        // A `>` inside a quoted DOCTYPE literal does not end it.
        assert_eq!(
            parse_services("<!DOCTYPE services \"a>b\"><services/>").unwrap(),
            Vec::new()
        );
        // A close tag inside a comment does not end the root:
        // the service after the comment is still read.
        let services =
            parse_services("<services><!-- </services> --><service name=\"foo\"/></services>")
                .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "foo");
        // Same for a close tag inside a CDATA section.
        let services =
            parse_services("<services><![CDATA[</services>]]><service name=\"foo\"/></services>")
                .unwrap();
        assert_eq!(services.len(), 1);
    }

    #[test]
    fn strict_parse_reads_definitions_with_absent_mode_distinct() {
        let services = parse_service_defs(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- header -->\n<services>\n  <service name=\"download_url\" mode=\"manual\">\n    <param name=\"url\">https://example.com/a?x=1&amp;y=2</param>\n    <param name=\"empty\"/>\n    <!-- a note -->\n  </service>\n  <service name=\"set_version\"/>\n  <service name=\"tar_scm\" mode=\"\"/>\n  <service name=\"obs_scm\" mode=\"bogus-mode\"><param name=\"x\"><![CDATA[a<b&c]]></param></service>\n</services>\n",
        )
        .unwrap();
        assert_eq!(services.len(), 4);
        assert_eq!(services[0].mode.as_deref(), Some("manual"));
        assert_eq!(services[0].params[0].value, "https://example.com/a?x=1&y=2");
        assert_eq!(services[0].params[1].value, "");
        assert_eq!(services[0].comments, vec!["a note".to_string()]);
        // Absent mode is None; a stored empty mode is Some("").
        assert_eq!(services[1].mode, None);
        assert_eq!(services[2].mode.as_deref(), Some(""));
        // An unknown mode is stored verbatim for the caller to judge.
        assert_eq!(services[3].mode.as_deref(), Some("bogus-mode"));
        assert_eq!(services[3].params[0].value, "a<b&c");
        assert_eq!(parse_service_defs("<services/>").unwrap(), Vec::new());
        // An uppercase MODE is no mode: the absent mode is what
        // the caller judges, exactly as a case-sensitive reader
        // sees it.
        let services =
            parse_service_defs("<services><service name=\"abc\" MODE=\"manual\"/></services>")
                .unwrap();
        assert_eq!(services[0].mode, None);
        // An entity spelling of a mode resolves to the mode.
        let services =
            parse_service_defs("<services><service name=\"abc\" mode=\"&#109;&#97;&#110;&#117;&#97;&#108;\"/></services>")
                .unwrap();
        assert_eq!(services[0].mode.as_deref(), Some("manual"));
        // Processing instructions are ignored wherever they
        // stand, and unknown attributes are accepted and not
        // carried: neither hides the mode the caller judges.
        let services = parse_service_defs(
            "<?pi before?><services extra=\"1\"><service name=\"abc\" mode=\"manual\" extra=\"2\"><param name=\"x\" extra=\"3\">a<?pi inside?>b</param><?pi in-service?></service></services><?pi after?>",
        )
        .unwrap();
        assert_eq!(services[0].mode.as_deref(), Some("manual"));
        assert_eq!(services[0].params[0].value, "ab");
    }

    #[test]
    fn strict_parse_refuses_unjudgeable_files() {
        for (label, text) in [
            ("empty", ""),
            ("no root", "<!-- only a comment -->"),
            ("wrong root", "<notservices/>"),
            ("link element", "<services><link project=\"x\"/></services>"),
            (
                "other element",
                "<services><service name=\"abc\"/><extra/></services>",
            ),
            (
                "qualified service",
                "<services xmlns:x=\"urn:y\"><x:service name=\"abc\" mode=\"manual\"/></services>",
            ),
            (
                "default namespace",
                "<services xmlns=\"urn:y\"><service name=\"abc\" mode=\"manual\"/></services>",
            ),
            (
                "qualified mode attribute",
                "<services xmlns:x=\"urn:y\"><service name=\"abc\" x:mode=\"manual\"/></services>",
            ),
            (
                "namespace declaration alone",
                "<services xmlns:x=\"urn:y\"><service name=\"abc\" mode=\"manual\"/></services>",
            ),
            (
                "missing name",
                "<services><service mode=\"manual\"/></services>",
            ),
            (
                "empty name",
                "<services><service name=\"\" mode=\"manual\"/></services>",
            ),
            (
                "short name",
                "<services><service name=\"ab\" mode=\"manual\"/></services>",
            ),
            (
                "slash name",
                "<services><service name=\"a/b\" mode=\"manual\"/></services>",
            ),
            (
                "colon name",
                "<services><service name=\"a:b\" mode=\"manual\"/></services>",
            ),
            (
                "whitespace name",
                "<services><service name=\"a b\" mode=\"manual\"/></services>",
            ),
            (
                "duplicate attribute",
                "<services><service name=\"abc\" name=\"def\"/></services>",
            ),
            (
                "unquoted attribute",
                "<services><service name=abc/></services>",
            ),
            (
                "attribute without value",
                "<services><service name=\"abc\" mode/></services>",
            ),
            (
                "literal lt in attribute",
                "<services><service name=\"a<b\"/></services>",
            ),
            (
                "undefined entity in attribute",
                "<services><service name=\"abc\" mode=\"&foo;\"/></services>",
            ),
            (
                "doctype entity mode",
                "<!DOCTYPE services [<!ENTITY m \"manual\">]><services><service name=\"abc\" mode=\"&m;\"/></services>",
            ),
            (
                "bare ampersand",
                "<services><service name=\"abc\"><param name=\"x\">a & b</param></service></services>",
            ),
            (
                "undefined entity in param",
                "<services><service name=\"abc\"><param name=\"x\">&foo;</param></service></services>",
            ),
            (
                "nul character reference",
                "<services><service name=\"abc\"><param name=\"x\">&#0;</param></service></services>",
            ),
            (
                "surrogate character reference",
                "<services><service name=\"abc\"><param name=\"x\">&#xD800;</param></service></services>",
            ),
            (
                "escape character reference in param",
                "<services><service name=\"abc\"><param name=\"x\">&#27;[2J</param></service></services>",
            ),
            (
                "non-XML character reference in service name",
                "<services><service name=\"ab&#xFFFE;\"/></services>",
            ),
            (
                "non-XML character reference in mode",
                "<services><service name=\"abc\" mode=\"manu&#xFFFF;al\"/></services>",
            ),
            (
                "non-XML character reference in param name",
                "<services><service name=\"abc\"><param name=\"x&#xFFFE;\">v</param></service></services>",
            ),
            (
                "non-XML character reference in unknown service attribute",
                "<services><service name=\"abc\" extra=\"&#xFFFF;\"/></services>",
            ),
            (
                "non-XML character reference in unknown root attribute",
                "<services extra=\"&#xFFFE;\"><service name=\"abc\"/></services>",
            ),
            (
                "non-XML character reference in unknown param attribute",
                "<services><service name=\"abc\"><param name=\"x\" extra=\"&#xFFFF;\">v</param></service></services>",
            ),
            (
                "mismatched end tag",
                "<services><service name=\"abc\"></services>",
            ),
            ("second root", "<services/><services/>"),
            ("text before root", "hello<services/>"),
            ("text after root", "<services/>hello"),
            ("stray text in root", "<services>hello</services>"),
            (
                "stray text in service",
                "<services><service name=\"abc\">hello</service></services>",
            ),
            (
                "non-param in service",
                "<services><service name=\"abc\"><extra/></service></services>",
            ),
            (
                "element in param",
                "<services><service name=\"abc\"><param name=\"x\">a<b/>b</param></service></services>",
            ),
            (
                "param without name",
                "<services><service name=\"abc\"><param>x</param></service></services>",
            ),
            ("cdata close in text", "<services>]]></services>"),
            ("xml 1.1 declaration", "<?xml version=\"1.1\"?><services/>"),
            (
                "non-utf8 declaration",
                "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><services/>",
            ),
            (
                "declaration away from start",
                "<!-- c --><?xml version=\"1.0\"?><services/>",
            ),
            ("truncated", "<services><service name=\"abc\">"),
            (
                "comment double hyphen",
                "<services><!-- a -- b --></services>",
            ),
        ] {
            let err = parse_service_defs(text).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{label}: {err:?}");
        }
        // A literal control character is not an XML character.
        let err = parse_service_defs("<services>\u{1}</services>").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // A bidi control in a mismatched closing tag reaches
        // quick-xml's diagnostic as raw expected/found names;
        // the error this parse returns carries it stripped,
        // never raw to the terminal.
        let err =
            parse_service_defs("<services><service name=\"abc\"></serv\u{202e}ice></services>")
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            !err.to_string().contains('\u{202e}'),
            "diagnostic carries a raw bidi control: {err:?}"
        );
    }

    #[test]
    fn service_state_running() {
        let http = fake_with(
            &dir_with_serviceinfo(
                "<serviceinfo code=\"running\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" lsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/>",
            ),
            None,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.service_state("openSUSE:Factory", "foo").unwrap(),
            Some(ServiceState {
                code: ServiceCode::Running,
                xsrcmd5: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                lsrcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
                error: None,
            })
        );
    }

    #[test]
    fn service_state_failed_carries_error() {
        let http = fake_with(
            &dir_with_serviceinfo(
                "<serviceinfo code=\"failed\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" lsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><error>service run failed: download_url: 404 Not Found\nsecond line</error></serviceinfo>",
            ),
            None,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.service_state("openSUSE:Factory", "foo").unwrap(),
            Some(ServiceState {
                code: ServiceCode::Failed,
                xsrcmd5: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                lsrcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
                error: Some(
                    "service run failed: download_url: 404 Not Found\nsecond line".to_string()
                ),
            })
        );
    }

    #[test]
    fn service_state_error_strips_terminal_controls() {
        // The error is server text, and the typed value is printed
        // raw to the terminal (state render, working-copy failure
        // message): escape sequences, carriage returns, bells, and
        // bidirectional marks are stripped at parse, while the
        // error's own newlines survive. The entity-decoded form
        // (`&#27;`) is stripped too: the strip runs after unescape.
        let http = fake_with(
            &dir_with_serviceinfo(
                "<serviceinfo code=\"failed\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" lsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><error>bad\u{1b}[2Jline\rwith\u{7}bell\nand\u{202e}bidi</error></serviceinfo>",
            ),
            None,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.service_state("openSUSE:Factory", "foo").unwrap(),
            Some(ServiceState {
                code: ServiceCode::Failed,
                xsrcmd5: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                lsrcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
                error: Some("badlinewithbell\nandbidi".to_string()),
            })
        );
        let http = fake_with(
            &dir_with_serviceinfo(
                "<serviceinfo code=\"failed\"><error>bad&#27;[2Jline</error></serviceinfo>",
            ),
            None,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .service_state("openSUSE:Factory", "foo")
                .unwrap()
                .and_then(|state| state.error),
            Some("badline".to_string())
        );
    }

    #[test]
    fn service_state_succeeded() {
        let http = fake_with(
            &dir_with_serviceinfo(
                "<serviceinfo code=\"succeeded\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" lsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"/>",
            ),
            None,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.service_state("openSUSE:Factory", "foo").unwrap(),
            Some(ServiceState {
                code: ServiceCode::Succeeded,
                xsrcmd5: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                lsrcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
                error: None,
            })
        );
    }

    #[test]
    fn service_state_none_without_serviceinfo() {
        let http = fake_with(DIR_NO_SERVICE, None);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.service_state("openSUSE:Factory", "foo").unwrap(),
            None
        );
    }

    #[test]
    fn service_state_unknown_code_is_malformed() {
        let http = fake_with(&dir_with_serviceinfo("<serviceinfo code=\"weird\"/>"), None);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .service_state("openSUSE:Factory", "foo")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        let http = fake_with(&dir_with_serviceinfo("<serviceinfo/>"), None);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .service_state("openSUSE:Factory", "foo")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
    }

    #[test]
    fn service_state_unterminated_serviceinfo_is_malformed() {
        // An open tag that never ends.
        let http = fake_with(&dir_with_serviceinfo("<serviceinfo code=\"failed\""), None);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .service_state("openSUSE:Factory", "foo")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        // An element that never closes.
        let http = fake_with(&dir_with_serviceinfo("<serviceinfo code=\"failed\">"), None);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .service_state("openSUSE:Factory", "foo")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        // An <error> that never closes is malformed, not a failure
        // without text.
        let http = fake_with(
            &dir_with_serviceinfo("<serviceinfo code=\"failed\"><error>oops</serviceinfo>"),
            None,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .service_state("openSUSE:Factory", "foo")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        // A self-closing <error/> is a failure without text, not a
        // malformed listing.
        let http = fake_with(
            &dir_with_serviceinfo("<serviceinfo code=\"failed\"><error/></serviceinfo>"),
            None,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.service_state("openSUSE:Factory", "foo").unwrap(),
            Some(ServiceState {
                code: ServiceCode::Failed,
                xsrcmd5: None,
                lsrcmd5: None,
                error: None,
            })
        );
    }

    #[test]
    fn service_state_second_error_is_malformed() {
        // The server writes at most one <error>: a second one
        // behind a first self-closing <error/> is malformed,
        // whether it never closes, carries text, or is
        // self-closing — it must not be silently dropped behind
        // the first self-closing one.
        for serviceinfo in [
            "<serviceinfo code=\"failed\"><error/><error></serviceinfo>",
            "<serviceinfo code=\"failed\"><error/><error>text</error></serviceinfo>",
            "<serviceinfo code=\"failed\"><error/><error/></serviceinfo>",
        ] {
            let http = fake_with(&dir_with_serviceinfo(serviceinfo), None);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert_eq!(
                client
                    .service_state("openSUSE:Factory", "foo")
                    .unwrap_err()
                    .kind(),
                ErrorKind::ServerError
            );
        }
    }

    #[test]
    fn service_state_missing_package_is_not_found() {
        let http = FakeHttp::new().with_get_error(DIRECTORY_URL, ErrorKind::NotFound);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .service_state("openSUSE:Factory", "foo")
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn service_state_on_project_uses_the_authed_listing() {
        // `_project` is not a Package row, so the public listing
        // 404s it; the read goes through the authed endpoint.
        let http = FakeHttp::new().with_get(PROJECT_DIRECTORY_URL, DIR_NO_SERVICE);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .service_state("openSUSE:Factory", "_project")
                .unwrap(),
            None
        );
        assert_eq!(
            http.get_calls(),
            vec![(PROJECT_DIRECTORY_URL.to_string(), true)]
        );
    }

    #[test]
    fn list_services_round_trips_the_stored_file() {
        let http = fake_with(DIR_WITH_SERVICE, Some(SV_MIXED_ALL));
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let services = client
            .list_services("openSUSE:Factory", "foo")
            .unwrap()
            .unwrap();
        assert_eq!(services.len(), 6);
        assert_eq!(services[0].name, "download_url");
        assert_eq!(services[4].name, "format_spec_file");
        assert_eq!(services[4].mode, None);
        // Directory first, then the file: two authenticated reads.
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (DIRECTORY_URL.to_string(), true),
                (SERVICE_URL.to_string(), true),
            ]
        );
    }

    #[test]
    fn list_services_none_without_service_file() {
        let http = fake_with(DIR_NO_SERVICE, None);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.list_services("openSUSE:Factory", "foo").unwrap(),
            None
        );
        // No file, so no cat: one read only.
        assert_eq!(http.get_calls(), vec![(DIRECTORY_URL.to_string(), true)]);
    }

    #[test]
    fn list_services_empty_file_is_an_empty_list() {
        let http = fake_with(DIR_WITH_SERVICE, Some("<services/>"));
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client.list_services("openSUSE:Factory", "foo").unwrap(),
            Some(Vec::new())
        );
    }

    #[test]
    fn list_services_malformed_file_fails_closed() {
        let http = fake_with(
            DIR_WITH_SERVICE,
            Some("<services><service mode=\"manual\"/></services>"),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .list_services("openSUSE:Factory", "foo")
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
    }

    #[test]
    fn list_services_missing_package_is_not_found() {
        let http = FakeHttp::new().with_get_error(DIRECTORY_URL, ErrorKind::NotFound);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .list_services("openSUSE:Factory", "foo")
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn list_services_on_project_uses_the_authed_endpoints() {
        // Both reads — directory and file — go through the authed
        // endpoints for `_project`; the public routes 404 it.
        let http = FakeHttp::new()
            .with_get(PROJECT_DIRECTORY_URL, DIR_WITH_SERVICE)
            .with_get(PROJECT_SERVICE_URL, SV_PROJECT_LINK);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let services = client
            .list_services("openSUSE:Factory", "_project")
            .unwrap()
            .unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "download_url");
        // Directory first, then the file: two authed reads.
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (PROJECT_DIRECTORY_URL.to_string(), true),
                (PROJECT_SERVICE_URL.to_string(), true),
            ]
        );
    }

    const TRIGGER_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory/foo?cmd=runservice";
    const META_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta";
    const OBSINFO_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo";
    const PUBLIC_META_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta";
    const PUBLIC_OBSINFO_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo";
    const META_PLAIN: &str = "<package name=\"foo\" project=\"openSUSE:Factory\"></package>";
    const META_SCMSYNC: &str = "<package name=\"foo\" project=\"openSUSE:Factory\"><scmsync>https://example.com/repo.git#main</scmsync></package>";
    const OBSINFO_WITH_URL: &str = "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://example.com/repo.git\nrevision: main\n";

    fn authed_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    /// The services of `SV_MIXED_ALL` the server never runs, in
    /// file order.
    fn skipped_mixed() -> Vec<SkippedService> {
        vec![
            SkippedService {
                name: "download_url".to_string(),
                mode: "manual".to_string(),
            },
            SkippedService {
                name: "tar_scm".to_string(),
                mode: "disabled".to_string(),
            },
            SkippedService {
                name: "obs_scm".to_string(),
                mode: "buildtime".to_string(),
            },
        ]
    }

    #[test]
    fn trigger_posts_runservice_and_returns_ok() {
        let http = fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL))
            .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
                .unwrap(),
            Some(ServiceTrigger {
                service: None,
                code: "ok".to_string(),
                scmsync: false,
                skipped: skipped_mixed(),
            })
        );
        // The stored file is read first (authed reads: the client
        // has credentials), then the trigger posts.
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (AUTHED_DIRECTORY_URL.to_string(), true),
                (AUTHED_SERVICE_URL.to_string(), true),
            ]
        );
        assert_eq!(
            http.post_calls(),
            vec![(TRIGGER_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn trigger_with_named_service_validates_against_the_stored_file() {
        let http = fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL))
            .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service(
                    "openSUSE:Factory",
                    "foo",
                    Some("format_spec_file"),
                    &DryRun::new(false),
                )
                .unwrap(),
            Some(ServiceTrigger {
                service: Some("format_spec_file".to_string()),
                code: "ok".to_string(),
                scmsync: false,
                skipped: skipped_mixed(),
            })
        );
        // The stored file is read first (authed reads: the client
        // has credentials), then the trigger posts.
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (AUTHED_DIRECTORY_URL.to_string(), true),
                (AUTHED_SERVICE_URL.to_string(), true),
            ]
        );
        assert_eq!(
            http.post_calls(),
            vec![(TRIGGER_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn trigger_with_unknown_service_is_not_found_without_a_post() {
        let http = fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL));
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service(
                    "openSUSE:Factory",
                    "foo",
                    Some("no_such_service"),
                    &DryRun::new(false),
                )
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_with_named_service_and_no_service_file_is_not_found() {
        let http = fake_with_authed(DIR_NO_SERVICE, None);
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service(
                    "openSUSE:Factory",
                    "foo",
                    Some("download_url"),
                    &DryRun::new(false),
                )
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_without_service_file_is_not_found_without_a_post() {
        // The `_service` check runs with no `--service` named too:
        // a package with no `_service` file fails closed before
        // any POST, instead of posting and failing on the server's
        // refusal. The scmsync check runs first: a plain meta and
        // a missing obsinfo read as not git-backed.
        let http = fake_with_authed(DIR_NO_SERVICE, None)
            .with_get(META_URL, META_PLAIN)
            .with_get_error(OBSINFO_URL, ErrorKind::NotFound);
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (AUTHED_DIRECTORY_URL.to_string(), true),
                (META_URL.to_string(), true),
                (OBSINFO_URL.to_string(), true),
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_scmsync_package_without_service_file_posts_runservice() {
        // No `_service` file, but the package is git-backed: the
        // backend routes runservice to the scmsync re-sync, so the
        // trigger queues it instead of refusing.
        let http = fake_with_authed(DIR_NO_SERVICE, None)
            .with_get(META_URL, META_SCMSYNC)
            .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
                .unwrap(),
            Some(ServiceTrigger {
                service: None,
                code: "ok".to_string(),
                scmsync: true,
                skipped: Vec::new(),
            })
        );
        // The meta read answers from `<scmsync>`, so no obsinfo
        // read follows.
        assert_eq!(
            http.get_calls(),
            vec![
                (AUTHED_DIRECTORY_URL.to_string(), true),
                (META_URL.to_string(), true),
            ]
        );
        assert_eq!(
            http.post_calls(),
            vec![(TRIGGER_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn trigger_scmsync_package_without_service_file_via_obsinfo_posts_runservice() {
        // The meta carries no `<scmsync>` (a Factory-style
        // package): detection falls back to the obsinfo `url`.
        let http = fake_with_authed(DIR_NO_SERVICE, None)
            .with_get(META_URL, META_PLAIN)
            .with_get(OBSINFO_URL, OBSINFO_WITH_URL)
            .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
                .unwrap(),
            Some(ServiceTrigger {
                service: None,
                code: "ok".to_string(),
                scmsync: true,
                skipped: Vec::new(),
            })
        );
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (AUTHED_DIRECTORY_URL.to_string(), true),
                (META_URL.to_string(), true),
                (OBSINFO_URL.to_string(), true),
            ]
        );
        assert_eq!(
            http.post_calls(),
            vec![(TRIGGER_URL.to_string(), String::new(), true)]
        );
    }

    #[test]
    fn trigger_scmsync_package_with_named_service_and_no_service_file_is_not_found() {
        // A named service never takes the scmsync path: there are
        // no services to name on a package without a `_service`
        // file, so the meta is not even read.
        let http = fake_with_authed(DIR_NO_SERVICE, None);
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service(
                    "openSUSE:Factory",
                    "foo",
                    Some("download_url"),
                    &DryRun::new(false),
                )
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            http.get_calls(),
            vec![(AUTHED_DIRECTORY_URL.to_string(), true)]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_missing_package_is_not_found() {
        // The directory listing itself 404s, so the `_service`
        // check fails closed before any POST.
        let http = FakeHttp::new().with_get_error(AUTHED_DIRECTORY_URL, ErrorKind::NotFound);
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_non_ok_answer_is_a_server_error() {
        for body in ["<status code=\"error\"/>", ""] {
            let http =
                fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL)).with_post(TRIGGER_URL, body);
            let client = authed_client(&http);
            assert_eq!(
                client
                    .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
                    .unwrap_err()
                    .kind(),
                ErrorKind::ServerError
            );
        }
    }

    #[test]
    fn trigger_invalid_names_fail_closed() {
        let http = FakeHttp::new().with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        for (project, package, service) in [
            ("bad/project", "foo", None),
            ("openSUSE:Factory", "bad/package", None),
            ("openSUSE:Factory", "foo", Some("ab")),
            ("openSUSE:Factory", "foo", Some("bad/name")),
            ("openSUSE:Factory", "foo", Some("")),
        ] {
            assert_eq!(
                client
                    .trigger_service(project, package, service, &DryRun::new(false))
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput,
                "project={project} package={package} service={service:?}"
            );
        }
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn trigger_without_credentials_fails_before_any_request() {
        // Without credentials the client refuses at construction,
        // before any request.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, crate::auth::Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn trigger_named_service_without_credentials_fails_before_any_request() {
        // Without credentials the client refuses at construction,
        // before any request.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, crate::auth::Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn trigger_dry_run_records_the_plan_and_posts_nothing() {
        let http = fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL))
            .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &dry_run)
                .unwrap(),
            None
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: trigger services for openSUSE:Factory/foo; skipped (never run on the server): download_url (manual), tar_scm (disabled), obs_scm (buildtime)".to_string()]
        );
        assert!(http.post_calls().is_empty());
        // The `_service` validation read runs for the unnamed
        // form too (read-only, before the dry-run guard), but
        // nothing is posted.
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (AUTHED_DIRECTORY_URL.to_string(), true),
                (AUTHED_SERVICE_URL.to_string(), true),
            ]
        );
        // The named form plans the name too — the `_service`
        // validation read runs again, but nothing is posted.
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .trigger_service(
                    "openSUSE:Factory",
                    "foo",
                    Some("format_spec_file"),
                    &dry_run,
                )
                .unwrap(),
            None
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: trigger services for openSUSE:Factory/foo (service format_spec_file); skipped (never run on the server): download_url (manual), tar_scm (disabled), obs_scm (buildtime)"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (AUTHED_DIRECTORY_URL.to_string(), true),
                (AUTHED_SERVICE_URL.to_string(), true),
                (AUTHED_DIRECTORY_URL.to_string(), true),
                (AUTHED_SERVICE_URL.to_string(), true),
            ]
        );
    }

    #[test]
    fn trigger_dry_run_with_unknown_service_is_not_found() {
        // The name check runs before the dry-run guard: a typo
        // fails in dry-run instead of reporting a clean plan, and
        // no plan is recorded.
        let http = fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL));
        let client = authed_client(&http);
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", Some("no_such_service"), &dry_run,)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert!(dry_run.plan().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_dry_run_without_service_file_is_not_found() {
        // The `_service` check runs before the dry-run guard with
        // no `--service` named either: a package with no `_service`
        // file fails the dry-run plan instead of reporting a clean
        // plan, and no plan is recorded. The scmsync check runs
        // first: a plain meta and a missing obsinfo read as not
        // git-backed.
        let http = fake_with_authed(DIR_NO_SERVICE, None)
            .with_get(META_URL, META_PLAIN)
            .with_get_error(OBSINFO_URL, ErrorKind::NotFound);
        let client = authed_client(&http);
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &dry_run,)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert!(dry_run.plan().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_dry_run_with_unreadable_scmsync_check_fails_closed() {
        // The scmsync check reads the package meta: when that read
        // errors, the dry-run plan fails like live instead of
        // planning a trigger the live path refuses.
        let http =
            fake_with_authed(DIR_NO_SERVICE, None).with_get_error(META_URL, ErrorKind::ServerError);
        let client = authed_client(&http);
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &dry_run,)
                .unwrap_err()
                .kind(),
            ErrorKind::ServerError
        );
        assert!(dry_run.plan().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_dry_run_without_service_file_is_not_found_on_the_authenticated_path() {
        // The existence check reads the authenticated
        // `_service`: the listing alone shows there is no file to
        // read, and the dry-run fails closed. The scmsync check
        // reads the authenticated meta and obsinfo the same way.
        let http = fake_with(DIR_NO_SERVICE, None)
            .with_get(PUBLIC_META_URL, META_PLAIN)
            .with_get_error(PUBLIC_OBSINFO_URL, ErrorKind::NotFound);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "foo", None, &dry_run,)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert!(dry_run.plan().is_empty());
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (DIRECTORY_URL.to_string(), true),
                (PUBLIC_META_URL.to_string(), true),
                (PUBLIC_OBSINFO_URL.to_string(), true),
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_dry_run_unreadable_service_listing_fails_the_plan() {
        // The stored file cannot be read (no canned response: the
        // package is missing or not readable): an unreadable
        // `_service` fails the plan, like live — a dry-run plan
        // never promises a trigger the live path would refuse.
        let http = FakeHttp::new();
        let client = authed_client(&http);
        let dry_run = DryRun::new(true);
        let err = client
            .trigger_service("openSUSE:Factory", "foo", None, &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(dry_run.plan().is_empty());
        assert!(http.post_calls().is_empty());
        let err = client
            .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        // The same failure repeats with a fresh client: an unreadable
        // listing fails the dry-run plan too.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let err = client
            .trigger_service("openSUSE:Factory", "foo", None, &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(dry_run.plan().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_dry_run_with_unreadable_service_file_fails_the_plan() {
        // The stored `_service` file cannot be read (no canned
        // response for the file: the listing is readable, the file
        // is not): an unreadable `_service` fails the plan, like
        // live.
        let http = fake_with_authed(DIR_WITH_SERVICE, None);
        let client = authed_client(&http);
        let dry_run = DryRun::new(true);
        let err = client
            .trigger_service("openSUSE:Factory", "foo", Some("download_url"), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(dry_run.plan().is_empty());
        assert!(http.post_calls().is_empty());
        let err = client
            .trigger_service(
                "openSUSE:Factory",
                "foo",
                Some("download_url"),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn trigger_dry_run_validates_on_the_authenticated_path() {
        // The name check reads the authenticated `_service`:
        // the plan is still recorded, and no POST goes out — the
        // credentials check runs after the dry-run guard.
        let http = fake_with(DIR_WITH_SERVICE, Some(SV_MIXED_ALL));
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .trigger_service(
                    "openSUSE:Factory",
                    "foo",
                    Some("format_spec_file"),
                    &dry_run,
                )
                .unwrap(),
            None
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: trigger services for openSUSE:Factory/foo (service format_spec_file); skipped (never run on the server): download_url (manual), tar_scm (disabled), obs_scm (buildtime)"
                    .to_string()
            ]
        );
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (DIRECTORY_URL.to_string(), true),
                (SERVICE_URL.to_string(), true),
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_on_project_package_is_rejected() {
        // `runservice` on `_project` is untested server behaviour:
        // the trigger refuses it rather than guessing.
        let http = FakeHttp::new().with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        assert_eq!(
            client
                .trigger_service("openSUSE:Factory", "_project", None, &DryRun::new(false))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn trigger_debug_channel_carries_decision_lines_only() {
        let (debug, lines) = Debug::captured(true, false);
        let http = fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL))
            .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http).with_debug(debug);
        let _ = client.trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false));
        let _ = client.trigger_service(
            "openSUSE:Factory",
            "foo",
            Some("format_spec_file"),
            &DryRun::new(false),
        );
        assert_eq!(
            captured_lines(&lines),
            vec![
                "list_services openSUSE:Factory/foo: 6 service(s)".to_string(),
                "trigger_service openSUSE:Factory/foo: ok".to_string(),
                "list_services openSUSE:Factory/foo: 6 service(s)".to_string(),
                "trigger_service openSUSE:Factory/foo: ok (service format_spec_file)".to_string(),
            ]
        );
    }

    #[test]
    fn reads_are_not_dry_run_guarded() {
        // The read operations carry no DryRun parameter — there is
        // no guard to test — so this characterizes the property
        // instead: the reads still send their requests. A dry run
        // suppresses mutations, never reads.
        let http = fake_with(DIR_WITH_SERVICE, Some(SV_MIXED_ALL));
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.service_state("openSUSE:Factory", "foo").is_ok());
        assert!(client.list_services("openSUSE:Factory", "foo").is_ok());
        assert_eq!(
            http.whole_file_get_calls(),
            vec![
                (DIRECTORY_URL.to_string(), true),
                (DIRECTORY_URL.to_string(), true),
                (SERVICE_URL.to_string(), true),
            ]
        );
    }

    #[test]
    fn debug_channel_carries_decision_lines_only() {
        let (debug, lines) = Debug::captured(true, false);
        let http = fake_with(DIR_WITH_SERVICE, Some(SV_MIXED_ALL));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug);
        let _ = client.service_state("openSUSE:Factory", "foo");
        let _ = client.list_services("openSUSE:Factory", "foo");
        assert_eq!(
            captured_lines(&lines),
            vec![
                "service_state openSUSE:Factory/foo: no serviceinfo".to_string(),
                "list_services openSUSE:Factory/foo: 6 service(s)".to_string(),
            ]
        );
    }

    #[test]
    fn debug_channel_never_prints_service_text_or_error_text() {
        // Even with bodies enabled, the call sites print only the
        // decision line: the _service text and the error text are
        // bodies, printed by the transport layer behind
        // --debug-body, never by the operation itself.
        let (debug, lines) = Debug::captured(true, true);
        let http = fake_with(
            "<directory name=\"foo\"><entry name=\"_service\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1\" mtime=\"1\"/><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"2\" mtime=\"1\"/><serviceinfo code=\"failed\"><error>secret failure text</error></serviceinfo></directory>",
            Some(SV_MIXED_ALL),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug);
        let _ = client.service_state("openSUSE:Factory", "foo");
        let _ = client.list_services("openSUSE:Factory", "foo");
        let lines = captured_lines(&lines);
        assert_eq!(
            lines,
            vec![
                "service_state openSUSE:Factory/foo: failed".to_string(),
                "list_services openSUSE:Factory/foo: 6 service(s)".to_string(),
            ]
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains("secret failure text"))
        );
        assert!(!lines.iter().any(|line| line.contains("download_url")));
    }

    #[test]
    fn debug_disabled_emits_nothing() {
        let (debug, lines) = Debug::captured(false, false);
        let http = fake_with(DIR_WITH_SERVICE, Some(SV_MIXED_ALL));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug);
        let _ = client.service_state("openSUSE:Factory", "foo");
        let _ = client.list_services("openSUSE:Factory", "foo");
        assert!(captured_lines(&lines).is_empty());
    }

    #[test]
    fn trigger_manual_only_package_refuses_locally_with_the_manualrun_hint() {
        // Every service is manual: the server answers runservice
        // with a bare 404, so the trigger refuses before any POST
        // and names the local path instead.
        let http = fake_with_authed(
            DIR_WITH_SERVICE,
            Some("<services><service name=\"tar_scm\" mode=\"manual\"/><service name=\"cargo_vendor\" mode=\"manual\"/></services>"),
        )
        .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        let err = client
            .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("no service the server can run")
                && err.context.contains("tar_scm (manual)")
                && err.context.contains("cargo_vendor (manual)"),
            "context names the skipped services: {}",
            err.context
        );
        assert!(
            err.remediation()
                .contains("local-build service-run --mode manualrun"),
            "remediation names the manualrun path: {}",
            err.remediation()
        );
        assert!(http.post_calls().is_empty());
        // Dry-run refuses the same way and records no plan.
        let dry_run = DryRun::new(true);
        let err = client
            .trigger_service("openSUSE:Factory", "foo", None, &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(dry_run.plan().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_without_server_runnable_services_refuses_for_every_local_mode() {
        // Disabled, localonly, buildtime, and an empty file take
        // the same local refusal; each names its own way to run.
        for (body, hint) in [
            (
                "<services><service name=\"tar_scm\" mode=\"disabled\"/></services>",
                "--mode disabledrun",
            ),
            (
                "<services><service name=\"tar_scm\" mode=\"localonly\"/></services>",
                "--mode localrun",
            ),
            (
                "<services><service name=\"obs_scm\" mode=\"buildtime\"/></services>",
                "runs at build time",
            ),
            ("<services></services>", "remove the file"),
        ] {
            let http = fake_with_authed(DIR_WITH_SERVICE, Some(body))
                .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
            let client = authed_client(&http);
            let err = client
                .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "body {body}");
            assert!(
                err.remediation().contains(hint),
                "remediation for {body} names {hint}: {}",
                err.remediation()
            );
            assert!(http.post_calls().is_empty(), "body {body}");
        }
    }

    #[test]
    fn trigger_named_manual_service_refuses_even_on_a_mixed_package() {
        // Naming a manual service asks for that service; the
        // server would silently run the others instead.
        let http = fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL))
            .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        let err = client
            .trigger_service(
                "openSUSE:Factory",
                "foo",
                Some("download_url"),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("download_url")
                && err.context.contains("mode manual")
                && err.context.contains("never runs on the server"),
            "context: {}",
            err.context
        );
        assert!(
            err.remediation()
                .contains("local-build service-run --mode manualrun"),
            "remediation: {}",
            err.remediation()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn trigger_named_duplicate_service_refuses_in_any_element_order() {
        // One manual definition of the named service refuses,
        // whichever element comes first.
        for body in [
            "<services><service name=\"dupsvc\" mode=\"manual\"/><service name=\"dupsvc\"/></services>",
            "<services><service name=\"dupsvc\"/><service name=\"dupsvc\" mode=\"manual\"/></services>",
        ] {
            let http = fake_with_authed(DIR_WITH_SERVICE, Some(body))
                .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
            let client = authed_client(&http);
            let err = client
                .trigger_service(
                    "openSUSE:Factory",
                    "foo",
                    Some("dupsvc"),
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "body {body}");
            assert!(http.post_calls().is_empty(), "body {body}");
        }
    }

    #[test]
    fn trigger_mixed_package_posts_and_reports_the_skipped_services() {
        // The server-side services trigger; the manual, disabled,
        // and buildtime ones are reported as skipped, never
        // silently dropped.
        let http = fake_with_authed(DIR_WITH_SERVICE, Some(SV_MIXED_ALL))
            .with_post(TRIGGER_URL, "<status code=\"ok\"/>");
        let client = authed_client(&http);
        let triggered = client
            .trigger_service("openSUSE:Factory", "foo", None, &DryRun::new(false))
            .unwrap()
            .expect("the trigger queued");
        assert_eq!(triggered.skipped, skipped_mixed());
        assert_eq!(
            http.post_calls(),
            vec![(TRIGGER_URL.to_string(), String::new(), true)]
        );
    }
}
