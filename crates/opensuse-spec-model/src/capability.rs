//! The literal RPM capability and rich-dependency grammar.
//!
//! A capability is a name, optionally bounded by a
//! comparison operator and an EVR (`libfoo.so.1()(64bit)`,
//! `foo >= 1:2.0-1`, `/usr/bin/foo`). Parenthesised names
//! are ordinary capabilities (`pkgconfig(foo)`,
//! `cmake(Foo)`, `perl(Module)`, `foo(x86-64)`); a rich
//! (boolean) dependency is recognised by its boolean
//! shape - a leading parenthesis or a boolean keyword -
//! never by the mere presence of parentheses.
//!
//! [`RichDependency`] is the boolean tree over plain
//! capabilities: `and`/`or`/`with` chains, a single
//! `without`, and a single `if`/`unless` with an optional
//! `else`, one operator kind per parenthesised level,
//! nesting through explicit parentheses. The old SUSE
//! build-dependency spellings record in the same tree, in
//! boolean operations as well as plain dependencies:
//! `=>`/`=<` bounds convert to the typed `>=`/`<=`
//! comparison, `a | b` alternatives (parenthesised or
//! not) convert to an `or` chain, `!foo` converts to a
//! `not` node, and `-foo` converts to a depreferred
//! node - the prjconf `Prefer: -foo` ranking spelling,
//! kept distinct from negation because a consumer ranks
//! it, never excludes by it. Rendering is canonical
//! (`>=`, `or`, `(not foo)`, `-foo`), so the typed tree
//! is the conversion, never a token-filtered text. The
//! tree is
//! literal grammar only: which shapes a consumer judges,
//! resolves, or refuses as unmodelled is consumer policy,
//! read off the tree - a consumer that judges only some
//! shapes refuses the rest whole, never by filtering
//! tokens out of the text before parsing.
//!
//! Parsing fails closed. A name outside the recorded
//! capability charset, a malformed EVR, a mixed-operator
//! level, an unparenthesised boolean other than the old
//! `|` alternatives, a dangling `|`/`!`/`-`, or nesting
//! past the depth bound is unparsable, never widened
//! into a judged capability. A plain [`Capability`]
//! carries none of the old spellings but the bounds:
//! `!foo` and `-foo` parse as rich nodes only, and a
//! leading `-` is never a capability name.

use crate::version::Evr;
use std::fmt;

/// One capability as RPM records it: a name, optionally
/// versioned. Rich boolean dependencies are not a
/// capability; they parse as [`RichDependency`] only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// The capability name, exactly as recorded.
    pub name: String,
    /// The comparison, when the capability is versioned.
    pub op: Option<CapabilityOp>,
    /// The EVR bound, when the capability is versioned.
    /// `op` and `evr` are both present or both absent in
    /// every parsed capability.
    pub evr: Option<String>,
}

/// The comparison a versioned capability carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityOp {
    /// `<`
    Less,
    /// `<=`
    LessEq,
    /// `=`
    Equal,
    /// `>=`
    GreaterEq,
    /// `>`
    Greater,
}

impl CapabilityOp {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "<" => Some(Self::Less),
            "<=" | "=<" => Some(Self::LessEq),
            "=" => Some(Self::Equal),
            ">=" | "=>" => Some(Self::GreaterEq),
            ">" => Some(Self::Greater),
            _ => None,
        }
    }
}

impl fmt::Display for CapabilityOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Less => "<",
            Self::LessEq => "<=",
            Self::Equal => "=",
            Self::GreaterEq => ">=",
            Self::Greater => ">",
        })
    }
}

impl Capability {
    /// Parse one plain capability string. `None` is
    /// unparsable: empty, a rich (boolean) dependency, a
    /// boolean keyword as the name, a name outside the
    /// RPM capability charset, an operator with no EVR,
    /// an EVR with no operator, or a malformed EVR.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() || text.starts_with('(') {
            return None;
        }
        let mut parts = text.split_whitespace();
        let name = parts.next()?;
        let (op, evr) = match (parts.next(), parts.next(), parts.next()) {
            (None, None, None) => (None, None),
            (Some(op), Some(evr), None) => (Some(CapabilityOp::parse(op)?), Some(evr)),
            _ => return None,
        };
        Self::from_parts(name, op, evr)
    }

    fn from_parts(name: &str, op: Option<CapabilityOp>, evr: Option<&str>) -> Option<Self> {
        if !valid_capability_name(name)
            || matches!(
                name,
                "and" | "or" | "with" | "without" | "if" | "else" | "unless" | "not"
            )
        {
            return None;
        }
        if let Some(evr) = evr
            && Evr::parse(evr).is_none()
        {
            return None;
        }
        Some(Self {
            name: name.to_string(),
            op,
            evr: evr.map(str::to_string),
        })
    }
}

impl fmt::Display for Capability {
    /// The canonical rendering: `name` or `name op evr`.
    /// A hand-built mismatched bound renders both parts as
    /// written (`foo 1`, `foo >=`), text [`Capability::parse`]
    /// refuses, never the bare name with the bound dropped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.op, &self.evr) {
            (Some(op), Some(evr)) => write!(f, "{} {op} {evr}", self.name),
            (Some(op), None) => write!(f, "{} {op}", self.name),
            (None, Some(evr)) => write!(f, "{} {evr}", self.name),
            (None, None) => f.write_str(&self.name),
        }
    }
}

/// One rich dependency: a plain capability, or a boolean
/// tree over plain capabilities. Every boolean level is
/// parenthesised in the text; [`RichDependency::Group`]
/// preserves a parenthesisation around a single operand
/// (`(foo)`, `((a or b))`) so a consumer can tell it from
/// the unparenthesised form and refuse it as policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RichDependency {
    /// A plain capability.
    Capability(Capability),
    /// A parenthesised single operand.
    Group(Box<RichDependency>),
    /// `(a and b ...)`: every side required.
    And(Vec<RichDependency>),
    /// `(a or b ...)`: one side required.
    Or(Vec<RichDependency>),
    /// `(a with b ...)`: the sides required together.
    With(Vec<RichDependency>),
    /// `(a without b)`: `a` required, `b` excluded.
    Without(Box<RichDependency>, Box<RichDependency>),
    /// `!foo`, `!(a or b)`, or `(not foo)`: the operand
    /// excluded. The old prjconf removal spelling, typed
    /// as negation for a consumer to judge.
    Not(Box<RichDependency>),
    /// `-foo`: the depreferred spelling. A ranking hint
    /// over the plain capability leaf, never negation;
    /// which list it ranks in is consumer policy.
    Depreferred(Box<Capability>),
    /// `(required if trigger [else fallback])`.
    If {
        /// The capability required when the trigger fires.
        required: Box<RichDependency>,
        /// The condition capability.
        trigger: Box<RichDependency>,
        /// The capability required when it does not fire.
        else_required: Option<Box<RichDependency>>,
    },
    /// `(required unless trigger [else fallback])`.
    Unless {
        /// The capability required when the trigger does
        /// not fire.
        required: Box<RichDependency>,
        /// The condition capability.
        trigger: Box<RichDependency>,
        /// The capability required when it fires.
        else_required: Option<Box<RichDependency>>,
    },
}

/// The deepest parenthesisation the grammar reads.
/// Recorded rich dependencies nest a handful of levels;
/// past this bound the text is exotic and fails closed
/// instead of recursing without limit.
const MAX_DEPTH: usize = 32;

impl RichDependency {
    /// Parse one dependency text, plain or rich. `None`
    /// is unparsable: an empty text, a malformed plain
    /// capability, a mixed-operator level, a second
    /// `without`/`if`/`unless`/`else` at one level, an
    /// unparenthesised boolean other than `|` alternatives,
    /// trailing text, or nesting past the depth bound.
    pub fn parse(text: &str) -> Option<Self> {
        let tokens = tokenize(text);
        let mut parser = Parser { tokens, pos: 0 };
        let first = parser.operand(0)?;
        // The old alternative spelling needs no
        // parentheses: `a | b | c` is one `or` chain.
        let dependency = if parser.peek() == Some(Token::Pipe) {
            let mut sides = vec![first];
            while parser.peek() == Some(Token::Pipe) {
                parser.pos += 1;
                sides.push(parser.operand(0)?);
            }
            RichDependency::Or(sides)
        } else {
            first
        };
        if parser.pos != parser.tokens.len() {
            return None;
        }
        Some(dependency)
    }

    /// Every plain capability the dependency names, in
    /// text order, across all branches.
    pub fn capabilities(&self) -> impl Iterator<Item = &Capability> {
        fn collect<'a>(dependency: &'a RichDependency, out: &mut Vec<&'a Capability>) {
            match dependency {
                RichDependency::Capability(cap) => out.push(cap),
                RichDependency::Group(inner) => collect(inner, out),
                RichDependency::And(sides)
                | RichDependency::Or(sides)
                | RichDependency::With(sides) => {
                    for side in sides {
                        collect(side, out);
                    }
                }
                RichDependency::Without(left, right) => {
                    collect(left, out);
                    collect(right, out);
                }
                RichDependency::Not(inner) => collect(inner, out),
                RichDependency::Depreferred(cap) => out.push(cap),
                RichDependency::If {
                    required,
                    trigger,
                    else_required,
                }
                | RichDependency::Unless {
                    required,
                    trigger,
                    else_required,
                } => {
                    collect(required, out);
                    collect(trigger, out);
                    if let Some(fallback) = else_required {
                        collect(fallback, out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        collect(self, &mut out);
        out.into_iter()
    }
}

impl fmt::Display for RichDependency {
    /// The canonical rendering: boolean levels
    /// parenthesised, operands space-separated, bounds
    /// as `name op evr`. Parsing the rendering of a tree
    /// [`RichDependency::parse`] produced reads the same
    /// tree. A hand-built chain under two sides renders
    /// unparsable text (`()`, `(a or)`), never a group or
    /// an empty level that reparses as another tree.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn chain(
            f: &mut fmt::Formatter<'_>,
            sides: &[RichDependency],
            keyword: &str,
        ) -> fmt::Result {
            if let [only] = sides {
                return write!(f, "({only} {keyword})");
            }
            f.write_str("(")?;
            for (index, side) in sides.iter().enumerate() {
                if index > 0 {
                    write!(f, " {keyword} ")?;
                }
                write!(f, "{side}")?;
            }
            f.write_str(")")
        }
        match self {
            Self::Capability(cap) => write!(f, "{cap}"),
            Self::Group(inner) => write!(f, "({inner})"),
            Self::And(sides) => chain(f, sides, "and"),
            Self::Or(sides) => chain(f, sides, "or"),
            Self::With(sides) => chain(f, sides, "with"),
            Self::Without(left, right) => write!(f, "({left} without {right})"),
            Self::Not(inner) => write!(f, "(not {inner})"),
            Self::Depreferred(cap) => write!(f, "-{cap}"),
            Self::If {
                required,
                trigger,
                else_required,
            } => {
                write!(f, "({required} if {trigger}")?;
                if let Some(fallback) = else_required {
                    write!(f, " else {fallback}")?;
                }
                f.write_str(")")
            }
            Self::Unless {
                required,
                trigger,
                else_required,
            } => {
                write!(f, "({required} unless {trigger}")?;
                if let Some(fallback) = else_required {
                    write!(f, " else {fallback}")?;
                }
                f.write_str(")")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Open,
    Close,
    Pipe,
    Bang,
    Word(&'a str),
}

/// Split dependency text into parenthesis and word
/// tokens. A parenthesis at a token start is a boolean
/// group; parentheses inside a word are the capability
/// name's own (`pkgconfig(foo)`, `libfoo.so.1()(64bit)`)
/// and stay in the word, balanced or not - the name
/// grammar judges them. A `)` that closes no name group
/// ends the word and is the boolean group's close.
fn tokenize(text: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        match c {
            '(' => tokens.push(Token::Open),
            ')' => tokens.push(Token::Close),
            '|' => tokens.push(Token::Pipe),
            // `!(...)` negates a group; a `!` before a word
            // stays in the word, where the operand grammar
            // judges `!foo` against `!=` and `!!foo`.
            '!' if text[start + 1..].starts_with('(') => tokens.push(Token::Bang),
            _ => {
                let mut depth = 0i32;
                let mut end = text.len();
                for (at, c) in chars.by_ref() {
                    if c.is_whitespace() {
                        end = at;
                        break;
                    }
                    match c {
                        '|' if depth == 0 => {
                            end = at;
                            tokens.push(Token::Word(&text[start..end]));
                            tokens.push(Token::Pipe);
                            end = usize::MAX;
                            break;
                        }
                        '(' => depth += 1,
                        ')' if depth == 0 => {
                            end = at;
                            // The close is its own token;
                            // re-read it next round by
                            // rewinding the iterator is not
                            // possible, so push it after.
                            tokens.push(Token::Word(&text[start..end]));
                            tokens.push(Token::Close);
                            end = usize::MAX;
                            break;
                        }
                        ')' => depth -= 1,
                        _ => {}
                    }
                }
                if end != usize::MAX {
                    tokens.push(Token::Word(&text[start..end]));
                }
            }
        }
    }
    tokens
}

struct Parser<'a> {
    tokens: Vec<Token<'a>>,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<Token<'a>> {
        self.tokens.get(self.pos).copied()
    }

    fn word(&mut self) -> Option<&'a str> {
        match self.peek() {
            Some(Token::Word(word)) => {
                self.pos += 1;
                Some(word)
            }
            _ => None,
        }
    }

    /// One operand: a parenthesised level, a negated or
    /// depreferred old spelling, or a plain capability
    /// with an optional bound.
    fn operand(&mut self, depth: usize) -> Option<RichDependency> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()? {
            Token::Open => {
                self.pos += 1;
                let dependency = self.level(depth + 1)?;
                if self.peek() != Some(Token::Close) {
                    return None;
                }
                self.pos += 1;
                Some(dependency)
            }
            Token::Bang => {
                self.pos += 1;
                Some(RichDependency::Not(Box::new(self.operand(depth)?)))
            }
            Token::Word(word) => {
                self.pos += 1;
                // The old spellings carry their prefix in
                // the word: `!foo` negates the leaf, `-foo`
                // deprecates it in ranking. A doubled or
                // dangling prefix names no capability and
                // refuses through the name grammar.
                if let Some(name) = word.strip_prefix('!') {
                    let leaf = self.capability(name)?;
                    return Some(RichDependency::Not(Box::new(RichDependency::Capability(
                        leaf,
                    ))));
                }
                if let Some(name) = word.strip_prefix('-') {
                    let leaf = self.capability(name)?;
                    return Some(RichDependency::Depreferred(Box::new(leaf)));
                }
                Some(RichDependency::Capability(self.capability(word)?))
            }
            _ => None,
        }
    }

    /// One plain capability leaf under `name`, consuming
    /// an optional bound. An operator-shaped word that is
    /// no recorded operator (`!=`, `<>`) is malformed
    /// text, never a name or a keyword the level could
    /// read past; the old `=>`/`=<` bounds are recorded
    /// operators and convert in [`CapabilityOp::parse`].
    fn capability(&mut self, name: &str) -> Option<Capability> {
        let (op, evr) = match self.peek() {
            Some(Token::Word(word)) if CapabilityOp::parse(word).is_some() => {
                self.pos += 1;
                (CapabilityOp::parse(word), Some(self.word()?))
            }
            Some(Token::Word(word)) if word.starts_with(['<', '>', '=', '!']) => {
                return None;
            }
            _ => (None, None),
        };
        Capability::from_parts(name, op, evr)
    }

    /// One parenthesised level: a single operand, a
    /// chain of one operator kind, a single `without`,
    /// or a single `if`/`unless` with an optional
    /// `else`. A second operator kind at the level is
    /// left unconsumed, so the caller's close check
    /// refuses the whole text.
    fn level(&mut self, depth: usize) -> Option<RichDependency> {
        // `(not foo)` is the canonical rendering of the
        // `!foo` spelling, so it reads back as the same
        // node; an unparenthesised `not` never reaches a
        // level and refuses as a name.
        if self.peek() == Some(Token::Word("not")) {
            self.pos += 1;
            return Some(RichDependency::Not(Box::new(self.operand(depth)?)));
        }
        let first = self.operand(depth)?;
        // `(a | b)` and `(a or b | c)` are one `or` chain:
        // the old alternative spelling and the keyword
        // name the same operator kind at this level.
        if matches!(self.peek(), Some(Token::Pipe) | Some(Token::Word("or"))) {
            let mut sides = vec![first];
            while matches!(self.peek(), Some(Token::Pipe) | Some(Token::Word("or"))) {
                self.pos += 1;
                sides.push(self.operand(depth)?);
            }
            return Some(RichDependency::Or(sides));
        }
        let keyword = match self.peek() {
            Some(Token::Word(word)) => word,
            _ => return Some(RichDependency::Group(Box::new(first))),
        };
        match keyword {
            "and" | "with" => {
                let mut sides = vec![first];
                while self.peek() == Some(Token::Word(keyword)) {
                    self.pos += 1;
                    sides.push(self.operand(depth)?);
                }
                Some(match keyword {
                    "and" => RichDependency::And(sides),
                    _ => RichDependency::With(sides),
                })
            }
            "without" => {
                self.pos += 1;
                let right = self.operand(depth)?;
                Some(RichDependency::Without(Box::new(first), Box::new(right)))
            }
            "if" | "unless" => {
                self.pos += 1;
                let trigger = self.operand(depth)?;
                let else_required = if self.peek() == Some(Token::Word("else")) {
                    self.pos += 1;
                    Some(Box::new(self.operand(depth)?))
                } else {
                    None
                };
                let required = Box::new(first);
                let trigger = Box::new(trigger);
                Some(if keyword == "if" {
                    RichDependency::If {
                        required,
                        trigger,
                        else_required,
                    }
                } else {
                    RichDependency::Unless {
                        required,
                        trigger,
                        else_required,
                    }
                })
            }
            _ => Some(RichDependency::Group(Box::new(first))),
        }
    }
}

/// Whether a capability name is in the RPM charset the
/// published distro records: an absolute valid path, a
/// `name:/path` file provide (`bash:/usr/bin/bash`), or a
/// base carrying at least one alphanumeric among
/// alphanumerics and `-._+~` with up to three
/// parenthesised suffix groups. Group content carries the
/// separators capability generators emit - `::`, a single
/// colon (`locale(pkg:lang)`, `mvn(group:artifact)`), a
/// leading colon with `=` (`font(:lang=aa)`), a slash
/// (`mimehandler(image/jpeg)`), `;` fields
/// (`postscriptdriver(vendor;model;)`), `@` locale
/// modifiers, and at most one nested group, closing the
/// content (`bundled(golang(example.com/pkg))`); separators
/// do not repeat or sit adjacent, `::` aside. Three
/// recorded generator shapes carry their own group grammar,
/// scoped to their base: modalias wildcards
/// (`modalias(pci:v*d*sv*sd*bc*sc*i*)`), a scoped npm name
/// (`npm(@scope/pkg)`), and PEP 508 extras on a python dist
/// provide (`python3dist(requests[security])`). An empty
/// group is the recorded form alone (`application()`,
/// `metainfo()`) or as the soname marker before `(64bit)`
/// (`libfoo.so.1()(64bit)`,
/// `gstreamer1(element-x)()(64bit)`). Nothing sits
/// between or after the groups. A name carrying any
/// other character or parenthesis placement (`oth/er`,
/// `oth;er`, `oth[er]`, `oth()er`, `oth()(er)`,
/// `libfoo.so.1()64bit`, a relative path `usr/bin/foo`)
/// is not a distinct capability; it is malformed
/// evidence collapsing to the identity it lexically
/// names, so it reads as unparsable text the touch arms
/// judge, never an exact-match miss that proves green.
/// The recorded shapes are exact-match distinct in RPM:
/// `application()` is provided and required as itself,
/// never as `application`.
fn valid_capability_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('(') {
        return false;
    }
    if name.starts_with('/') {
        return valid_capability_path(name) && balanced_parens(name);
    }
    fn charset(c: char) -> bool {
        c.is_ascii_alphanumeric() || "-._+~".contains(c)
    }
    /// A plain base: the charset, with at least one
    /// alphanumeric - a punctuation-only base (`-`, `..`,
    /// `-(foo)`) names no recorded capability.
    fn valid_base(base: &str) -> bool {
        // A leading `-` is the depreferred spelling, never
        // a name: `-foo` records as a rich node, and a
        // plain capability carrying it is unparsable.
        !base.is_empty()
            && !base.starts_with('-')
            && base.chars().all(charset)
            && base.chars().any(|c| c.is_ascii_alphanumeric())
    }
    fn group_charset(c: char) -> bool {
        // Font capability names carry the font's own
        // script; the rest is the recorded ASCII separator
        // set.
        c.is_alphanumeric() || "-._+~:;/=@'\\".contains(c)
    }
    /// A scoped npm group: `@scope/pkg`, each side a plain
    /// npm name segment.
    fn valid_scoped_npm(content: &str) -> bool {
        fn segment(text: &str) -> bool {
            !text.is_empty()
                && text
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c))
        }
        match content
            .strip_prefix('@')
            .and_then(|rest| rest.split_once('/'))
        {
            Some((scope, pkg)) => segment(scope) && segment(pkg),
            None => false,
        }
    }
    /// A python dist extras group: `name[extra,extra]`, the
    /// PEP 508 extras spelling the dist generators record.
    fn valid_python_extras(content: &str) -> bool {
        fn segment(text: &str) -> bool {
            !text.is_empty()
                && text
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
        }
        match content.split_once('[') {
            Some((name, rest)) => match rest.strip_suffix(']') {
                Some(extras) => segment(name) && extras.split(',').all(segment),
                None => false,
            },
            None => false,
        }
    }
    /// Whether the base is a python dist generator base:
    /// `python3dist`, `python3.11dist`, and their kin.
    fn python_dist_base(base: &str) -> bool {
        match base
            .strip_prefix("python")
            .and_then(|rest| rest.strip_suffix("dist"))
        {
            Some(version) => {
                version.chars().all(|c| c.is_ascii_digit() || c == '.')
                    && version.chars().next().is_none_or(|c| c.is_ascii_digit())
            }
            None => false,
        }
    }
    /// One group's content: nonempty, recorded separator
    /// characters only, separators never repeated or
    /// adjacent (`::` aside), at most one nested group and
    /// it closes the content with alphanumeric content of
    /// its own, and no empty nested group. The modalias,
    /// scoped-npm, and python-extras shapes judge by their
    /// own group grammar, scoped to their base.
    fn valid_group(content: &str, base: &str) -> bool {
        if base == "npm" && content.starts_with('@') {
            return valid_scoped_npm(content);
        }
        if python_dist_base(base) && content.contains('[') {
            return valid_python_extras(content);
        }
        let modalias = base == "modalias";
        fn separator(c: char) -> bool {
            matches!(c, ':' | '/' | ';' | '=' | '@')
        }
        let adjacent_separators = content
            .chars()
            .zip(content.chars().skip(1))
            .any(|(a, b)| separator(a) && separator(b) && !(a == ':' && b == ':'));
        let nested = content.split_once('(').map(|(_, rest)| {
            rest.strip_suffix(')')
                .is_some_and(|inner| inner.chars().any(|c| c.is_alphanumeric()))
        });
        if content.is_empty()
            || !content.chars().any(|c| c.is_alphanumeric())
            || content.contains(":::")
            || content.starts_with("::")
            || content.ends_with("::")
            || adjacent_separators
            || content.matches('(').count() > 1
            || nested == Some(false)
            || (content.starts_with(':')
                && !content
                    .chars()
                    .nth(1)
                    .is_some_and(|c| c.is_alphanumeric() || c == '_'))
            || !content
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, ':' | '_'))
            || !content.chars().last().is_some_and(|c| {
                c.is_alphanumeric() || matches!(c, ';' | ')' | '+' | ':') || (modalias && c == '*')
            })
        {
            return false;
        }
        let mut depth = 0i32;
        let mut previous = '\0';
        for c in content.chars() {
            match c {
                '(' => {
                    depth += 1;
                    if depth > 1 {
                        return false;
                    }
                }
                ')' => {
                    if previous == '(' {
                        return false;
                    }
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ if group_charset(c) || (modalias && c == '*') => {}
                _ => return false,
            }
            previous = c;
        }
        depth == 0
    }
    let Some(open) = name.find('(') else {
        if valid_base(name) {
            return true;
        }
        // The `name:/path` file provide: a plain base, a
        // colon, and an absolute valid path. Parentheses in
        // the path balance, as in a bare absolute path: a
        // stray close (`bash:/usr/bin/foo)bar`) is malformed
        // text, never a distinct capability.
        return match name.split_once(":/") {
            Some((base, path)) => {
                valid_base(base)
                    && balanced_parens(name)
                    && valid_capability_path(&format!("/{path}"))
            }
            None => false,
        };
    };
    let (base, mut rest) = name.split_at(open);
    if !valid_base(base) {
        return false;
    }
    // Split the suffix into its top-level groups; a
    // nested group stays inside its outer group's content.
    let mut groups: Vec<&str> = Vec::new();
    while let Some(stripped) = rest.strip_prefix('(') {
        let mut depth = 1i32;
        let mut close = None;
        for (at, c) in stripped.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(at);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else {
            return false;
        };
        groups.push(&stripped[..close]);
        if groups.len() > 3 {
            return false;
        }
        rest = &stripped[close + 1..];
    }
    if !rest.is_empty() {
        return false;
    }
    match groups.as_slice() {
        [only] => only.is_empty() || valid_group(only, base),
        [first, second] => {
            (valid_group(first, base) || (first.is_empty() && *second == "64bit"))
                && valid_group(second, base)
        }
        [first, second, third] => {
            valid_group(first, base) && second.is_empty() && *third == "64bit"
        }
        _ => false,
    }
}

/// Parentheses in a capability name balance and never
/// close before they open.
fn balanced_parens(name: &str) -> bool {
    let mut depth = 0i32;
    for c in name.chars() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn valid_capability_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && !path.ends_with('/')
        && !path.split('/').any(|part| part == ".." || part == ".")
        && !path.contains("//")
        // A `|` in a path is the old alternative
        // spelling, never part of a file capability:
        // the rich grammar splits it into an `or` chain,
        // so a plain parse carrying it would name a leaf
        // nothing provides.
        && !path.contains('|')
        && !path.chars().any(|c| c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(name: &str) -> RichDependency {
        RichDependency::Capability(Capability {
            name: name.to_string(),
            op: None,
            evr: None,
        })
    }

    fn bound(name: &str, op: CapabilityOp, evr: &str) -> RichDependency {
        RichDependency::Capability(Capability {
            name: name.to_string(),
            op: Some(op),
            evr: Some(evr.to_string()),
        })
    }

    #[test]
    fn plain_capabilities_parse() {
        for text in [
            "foo",
            "foo-bar_baz+qux~1",
            "pkgconfig(foo)",
            "cmake(Foo)",
            "perl(Module::Name)",
            "libfoo.so.1()(64bit)",
            "foo(x86-64)",
            "application()",
            "font(:lang=aa)",
            "mimehandler(image/jpeg)",
            "bundled(golang(example.com/pkg))",
            "/usr/bin/foo",
            "bash:/usr/bin/bash",
            "locale(pkg:lang)",
            "postscriptdriver(vendor;model;)",
            "gstreamer1(element-x)()(64bit)",
            "libfoo.so.1(GLIBC_2.2.5)(64bit)",
            "modalias(pci:v00008086d00001234sv*sd*bc03sc*i*)",
            "modalias(usb:v*p*d*dc*dsc*dp*ic*isc*ip*in*)",
            "npm(@scope/pkg)",
            "npm(@scope/pkg-name)",
            "python3.11dist(requests[security])",
            "python3dist(foo[bar,baz])",
            "python3dist(requests)",
        ] {
            let parsed = Capability::parse(text).expect(text);
            assert_eq!(parsed.name, text);
            assert_eq!(parsed.op, None);
            assert_eq!(parsed.to_string(), text);
            assert_eq!(
                RichDependency::parse(text),
                Some(RichDependency::Capability(parsed))
            );
        }
        let parsed = Capability::parse("foo >= 1:2.0-1").expect("bound");
        assert_eq!(parsed.op, Some(CapabilityOp::GreaterEq));
        assert_eq!(parsed.evr.as_deref(), Some("1:2.0-1"));
        assert_eq!(parsed.to_string(), "foo >= 1:2.0-1");
        for (text, op) in [
            ("foo < 1", CapabilityOp::Less),
            ("foo <= 1", CapabilityOp::LessEq),
            ("foo = 1", CapabilityOp::Equal),
            ("foo > 1", CapabilityOp::Greater),
            ("foo => 1", CapabilityOp::GreaterEq),
            ("foo =< 1", CapabilityOp::LessEq),
        ] {
            assert_eq!(Capability::parse(text).expect(text).op, Some(op));
        }
    }

    #[test]
    fn malformed_plain_capabilities_refuse() {
        for text in [
            "",
            "   ",
            "(foo)",
            "foo or bar",
            "and",
            "or",
            "with",
            "without",
            "if",
            "else",
            "unless",
            "not",
            "oth/er",
            "oth;er",
            "oth[er]",
            "oth()er",
            "oth()(er)",
            "libfoo.so.1()64bit",
            "usr/bin/foo",
            "/usr/bin/",
            "/usr//bin/foo",
            "/usr/../bin/foo",
            "foo >=",
            "foo 1.0",
            "foo >= 1.0 extra",
            "foo >= 1.0-1-2",
            "foo >= .1",
            "foo >= 1.0-",
            "foo != 1.0",
            "!foo",
            "-foo",
            "foo | bar",
            "/usr/bin/foo|/usr/bin/bar",
            "bash:/usr/bin/foo|/usr/bin/bar",
            "foo>=1.0",
            "pkgconfig(",
            "pkgconfig(foo",
            "pkgconfig()()()()",
            "bash:/usr/bin/foo)bar",
            "-",
            ".",
            "..",
            "_",
            "~",
            "-(foo)",
            "-:/usr/bin/foo",
            "foo(a(b)c)",
            "foo(a(b)c(d))",
            "foo(a//b)",
            "foo(a;;b)",
            "foo(:=aa)",
            "foo(a:=b)",
            "foo(a*b)",
            "modalias(*)",
            "npm(@scope)",
            "npm(@/pkg)",
            "npm(@scope/)",
            "npm(@scope/pkg/extra)",
            "foo(@scope/pkg)",
            "python3dist(foo[])",
            "python3dist(foo[bar,])",
            "python3dist(foo[bar]baz)",
            "python3dist([bar])",
            "foo(bar[baz])",
        ] {
            assert_eq!(Capability::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn rich_shapes_parse() {
        assert_eq!(
            RichDependency::parse("(foo)"),
            Some(RichDependency::Group(Box::new(cap("foo"))))
        );
        assert_eq!(
            RichDependency::parse("(foo >= 1)"),
            Some(RichDependency::Group(Box::new(bound(
                "foo",
                CapabilityOp::GreaterEq,
                "1"
            ))))
        );
        assert_eq!(
            RichDependency::parse("(a or b or c)"),
            Some(RichDependency::Or(vec![cap("a"), cap("b"), cap("c")]))
        );
        assert_eq!(
            RichDependency::parse("(a and b)"),
            Some(RichDependency::And(vec![cap("a"), cap("b")]))
        );
        assert_eq!(
            RichDependency::parse("(a with b with c)"),
            Some(RichDependency::With(vec![cap("a"), cap("b"), cap("c")]))
        );
        assert_eq!(
            RichDependency::parse("(a without b)"),
            Some(RichDependency::Without(
                Box::new(cap("a")),
                Box::new(cap("b"))
            ))
        );
        assert_eq!(
            RichDependency::parse("(a if b)"),
            Some(RichDependency::If {
                required: Box::new(cap("a")),
                trigger: Box::new(cap("b")),
                else_required: None,
            })
        );
        assert_eq!(
            RichDependency::parse("(a if b else c)"),
            Some(RichDependency::If {
                required: Box::new(cap("a")),
                trigger: Box::new(cap("b")),
                else_required: Some(Box::new(cap("c"))),
            })
        );
        assert_eq!(
            RichDependency::parse("(a unless b else c)"),
            Some(RichDependency::Unless {
                required: Box::new(cap("a")),
                trigger: Box::new(cap("b")),
                else_required: Some(Box::new(cap("c"))),
            })
        );
        // Nesting and parenthesised capability names.
        assert_eq!(
            RichDependency::parse("((a or pkgconfig(b)) and c)"),
            Some(RichDependency::And(vec![
                RichDependency::Or(vec![cap("a"), cap("pkgconfig(b)")]),
                cap("c"),
            ]))
        );
        assert_eq!(
            RichDependency::parse("((a or b))"),
            Some(RichDependency::Group(Box::new(RichDependency::Or(vec![
                cap("a"),
                cap("b")
            ]))))
        );
        // Adjacent closes: a parenthesised capability name
        // inside a boolean group.
        assert_eq!(
            RichDependency::parse("(pkgconfig(foo))"),
            Some(RichDependency::Group(Box::new(cap("pkgconfig(foo)"))))
        );
        assert_eq!(
            RichDependency::parse("(libfoo.so.1()(64bit))"),
            Some(RichDependency::Group(Box::new(cap("libfoo.so.1()(64bit)"))))
        );
        // Bounds inside rich sides, range shape included.
        assert_eq!(
            RichDependency::parse("(foo >= 1 with foo < 2)"),
            Some(RichDependency::With(vec![
                bound("foo", CapabilityOp::GreaterEq, "1"),
                bound("foo", CapabilityOp::Less, "2"),
            ]))
        );
    }

    #[test]
    fn old_suse_spellings_convert_typed() {
        // Bounds convert to the typed comparison and
        // render canonical, plain and inside boolean
        // operations alike.
        for (text, canonical) in [
            ("foo => 1.0", "foo >= 1.0"),
            ("foo =< 1.0", "foo <= 1.0"),
            ("(foo => 1 or bar =< 2)", "(foo >= 1 or bar <= 2)"),
            ("((a => 1) and (b =< 2))", "((a >= 1) and (b <= 2))"),
        ] {
            let parsed = RichDependency::parse(text).expect(text);
            assert_eq!(parsed.to_string(), canonical, "{text:?}");
            assert_eq!(RichDependency::parse(canonical), Some(parsed));
        }
        // Alternatives convert to one `or` chain,
        // parenthesised, bare, spaced, or tight, mixed
        // with the keyword at one level.
        for text in ["a | b", "a|b", "(a | b)"] {
            assert_eq!(
                RichDependency::parse(text),
                Some(RichDependency::Or(vec![cap("a"), cap("b")])),
                "{text:?}"
            );
        }
        for text in ["(a or b | c)", "(a | b or c)"] {
            assert_eq!(
                RichDependency::parse(text),
                Some(RichDependency::Or(vec![cap("a"), cap("b"), cap("c")])),
                "{text:?}"
            );
        }
        assert_eq!(
            RichDependency::parse("foo => 1 | bar =< 2 | baz"),
            Some(RichDependency::Or(vec![
                bound("foo", CapabilityOp::GreaterEq, "1"),
                bound("bar", CapabilityOp::LessEq, "2"),
                cap("baz"),
            ]))
        );
        // `!foo` is negation, `-foo` is depreferred
        // ranking; the two never convert into each other,
        // and both record inside boolean operations.
        assert_eq!(
            RichDependency::parse("!foo"),
            Some(RichDependency::Not(Box::new(cap("foo"))))
        );
        assert_eq!(
            RichDependency::parse("(not foo)"),
            RichDependency::parse("!foo")
        );
        assert_eq!(
            RichDependency::parse("!(a or b)"),
            Some(RichDependency::Not(Box::new(RichDependency::Or(vec![
                cap("a"),
                cap("b")
            ]))))
        );
        assert_eq!(
            RichDependency::parse("-foo"),
            Some(RichDependency::Depreferred(Box::new(Capability {
                name: "foo".to_string(),
                op: None,
                evr: None,
            })))
        );
        assert_eq!(
            RichDependency::parse("((a and !b) or -c)"),
            Some(RichDependency::Or(vec![
                RichDependency::And(vec![cap("a"), RichDependency::Not(Box::new(cap("b"))),]),
                RichDependency::Depreferred(Box::new(Capability {
                    name: "c".to_string(),
                    op: None,
                    evr: None,
                })),
            ]))
        );
        assert_eq!(
            RichDependency::parse("!foo >= 1"),
            Some(RichDependency::Not(Box::new(bound(
                "foo",
                CapabilityOp::GreaterEq,
                "1"
            ))))
        );
        // Canonical rendering round-trips every node.
        for (text, canonical) in [
            ("!foo", "(not foo)"),
            ("!(a or b)", "(not (a or b))"),
            ("-foo", "-foo"),
            ("a | b", "(a or b)"),
            ("(!foo | -bar)", "((not foo) or -bar)"),
        ] {
            let parsed = RichDependency::parse(text).expect(text);
            assert_eq!(parsed.to_string(), canonical, "{text:?}");
            assert_eq!(RichDependency::parse(canonical), Some(parsed));
        }
        // The walk names negated and depreferred leaves.
        let parsed = RichDependency::parse("(!a | -b)").expect("walk");
        let names: Vec<&str> = parsed.capabilities().map(|cap| cap.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn malformed_rich_shapes_refuse() {
        for text in [
            "()",
            "( )",
            "a or b",
            "a and b",
            "(a or)",
            "(or a)",
            "(a and b or c)",
            "(a or b and c)",
            "(a with b or c)",
            "(a without b without c)",
            "(a if b if c)",
            "(a if b else c else d)",
            "(a else b)",
            "(a not b)",
            "(a b)",
            "(a or b) c",
            "(a or b))",
            "((a or b)",
            "(a != 1 or b)",
            "a |",
            "| a",
            "a || b",
            "(a |)",
            "(| a)",
            "(a | b and c)",
            "(a and b | c)",
            "!",
            "-",
            "! foo",
            "- foo",
            "!!foo",
            "--foo",
            "!(a",
            "(not)",
            "(not a b)",
            "not a",
            "a | b and c",
            "(a >= or b)",
            "(a >= 1.0-1-2 or b)",
            "(oth/er or b)",
            "(a or oth;er)",
        ] {
            assert_eq!(RichDependency::parse(text), None, "{text:?}");
        }
        // Nesting at the bound parses; past it fails closed.
        let at_bound = format!("{}a{}", "(".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
        assert!(RichDependency::parse(&at_bound).is_some());
        let deep = format!(
            "{}a{}",
            "(".repeat(MAX_DEPTH + 1),
            ")".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(RichDependency::parse(&deep), None);
    }

    #[test]
    fn hand_built_trees_outside_parsed_invariants_render_unparsable() {
        // A mismatched bound never renders as the bare name
        // or drops its operator.
        for capability in [
            Capability {
                name: "foo".to_string(),
                op: None,
                evr: Some("1".to_string()),
            },
            Capability {
                name: "foo".to_string(),
                op: Some(CapabilityOp::GreaterEq),
                evr: None,
            },
        ] {
            assert_eq!(Capability::parse(&capability.to_string()), None);
            assert_ne!(capability.to_string(), "foo");
        }
        // A hand-built name carrying an old spelling
        // renders that spelling's text, which reparses
        // as the rich node, never as the plain leaf.
        for name in ["a|b", "!foo", "-foo"] {
            let capability = Capability {
                name: name.to_string(),
                op: None,
                evr: None,
            };
            assert_eq!(Capability::parse(&capability.to_string()), None);
            assert!(RichDependency::parse(&capability.to_string()).is_some());
        }
        // A chain under two sides never renders as a group
        // or an empty level that reparses as another tree.
        for dependency in [
            RichDependency::And(vec![]),
            RichDependency::Or(vec![cap("a")]),
            RichDependency::With(vec![cap("a")]),
        ] {
            assert_eq!(RichDependency::parse(&dependency.to_string()), None);
        }
    }

    #[test]
    fn rendering_round_trips_and_capabilities_walk() {
        for text in [
            "foo",
            "foo >= 1:2.0-1",
            "(foo)",
            "(a or b or c)",
            "(a and b)",
            "(a with b with c)",
            "(a without b)",
            "(a if b)",
            "(a if b else c)",
            "(a unless b else c)",
            "((a or pkgconfig(b)) and c >= 1)",
        ] {
            let parsed = RichDependency::parse(text).expect(text);
            assert_eq!(parsed.to_string(), text);
            assert_eq!(RichDependency::parse(&parsed.to_string()), Some(parsed));
        }
        // Whitespace canonicalises.
        let parsed = RichDependency::parse("(  a   or   b )").expect("spaced");
        assert_eq!(parsed.to_string(), "(a or b)");
        let parsed = RichDependency::parse("((a or b) if c else d)").expect("nested");
        let names: Vec<&str> = parsed.capabilities().map(|cap| cap.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "d"]);
    }
}
