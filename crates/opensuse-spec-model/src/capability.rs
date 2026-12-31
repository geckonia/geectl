//! The RPM capability and rich-dependency grammar.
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
//! is the conversion, never a token-filtered text.
//! The pre-boolean zypp spellings are tag-dependent, as
//! libsolv reads them, and record through
//! [`RichDependency::parse_tagged`]: `packageand(a:b:c)`
//! in `Supplements` alone converts to an `and` over its
//! operands (`pattern:foo` kept whole, empty operands
//! skipped, namespace operands converting as in rich),
//! `modalias(...)`/`language(...)`/`filesystem(...)`
//! in `Supplements` record as
//! namespace nodes, `locale(...)` and the split-provides
//! `pkg:/file` form in `Provides` record as the forms
//! that generate supplements, and `otherproviders(sym)`
//! in `Conflicts` alone records as the self-conflict
//! node. The solver `namespace:splitprovides(...)` and
//! `namespace:otherproviders(...)` forms read back
//! where they render. Inside a rich dependency only the namespace
//! spellings recurse; `packageand` there is a plain
//! recorded name, never converted. There is no zypp
//! `packageor`/`packagenot`/`packagewith` spelling;
//! those bases fail closed in every tag. In a tag where
//! a spelling has no zypp meaning it is the plain
//! recorded capability name RPM carries.
//!
//! A macro-bearing leaf records as its own node,
//! [`RichDependency::MacroCapability`], never as a literal
//! [`Capability`]: the name and EVR atoms keep their macro
//! spans as written (`%{name} => %{version}` converts to
//! the typed `>=` bound over the unexpanded atoms, so a
//! consumer converts the spelling without token-filtering
//! text), and expansion is the consumer's state, not the
//! grammar's. A macro atom is literal segments and macro
//! constructs in one token - a plain or brace invocation,
//! an expression, or a shell construct - whose literal
//! segments judge in the recorded name/EVR grammar with
//! each construct standing as one atom segment. A
//! conditional construct (`%{?dist}`) records only as a
//! segment of a larger atom (`1.0%{?dist}`): an atom made
//! of conditional constructs alone can expand to nothing,
//! so it names no capability and fails closed, as do a
//! parameter or unsupported construct, an unclosed or
//! inexact span, a brace argument carrying dependency
//! structure (whitespace, `|`, a comparison), and a
//! definition keyword in dependency position. Which
//! shapes a consumer judges, resolves, expands, or refuses
//! as unmodelled is consumer policy, read off the tree -
//! a consumer that judges only some shapes refuses the
//! rest whole, never by filtering tokens out of the text
//! before parsing.
//!
//! Parsing fails closed. A name outside the recorded
//! capability charset, a malformed EVR, a mixed-operator
//! level, an unparenthesised boolean other than the old
//! `|` alternatives, a dangling `|`/`!`/`-`, or nesting
//! past the depth bound is unparsable, never widened
//! into a judged capability. A plain [`Capability`]
//! carries no macro text and none of the old spellings
//! but the bounds: `!foo` and `-foo` parse as rich nodes
//! only, a leading `-` is never a capability name, and
//! the depreferred `-foo` ranking form carries no macro
//! leaf.

use crate::document::{
    MacroArgumentSeparator, MacroConstruct, MacroConstructKind, parse_macro_construct_with_budget,
};
use crate::version::Evr;
use std::fmt;

/// One capability as RPM records it: a name, optionally
/// versioned. Rich boolean dependencies are not a
/// capability; they parse as [`RichDependency`] only.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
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
        // A literal capability carries no macro text: a
        // macro-bearing name records as the macro leaf
        // instead, in a path or split-provides spelling
        // exactly as in a plain name, never as a recorded
        // name a consumer could judge literally.
        if name.contains('%')
            || !valid_capability_name(name)
            || invented_zypp_base(name)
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

/// One macro-bearing capability leaf: a name atom, an
/// EVR atom, or both carrying macro spans, optionally
/// bounded. The atoms stand exactly as written, macro
/// spans unexpanded: which capability the leaf names
/// after expansion is the consumer's state, so this is
/// never a literal [`Capability`] a consumer may judge
/// by name or EVR. Rendering normalises the bound
/// (`=>`/`=<` record as `>=`/`<=`) and preserves the
/// atoms, so the typed tree converts a legacy spelling
/// without token-filtering text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacroCapability {
    /// The name atom, exactly as written.
    pub name: String,
    /// The comparison, when the leaf is versioned.
    pub op: Option<CapabilityOp>,
    /// The EVR atom, when the leaf is versioned.
    /// `op` and `evr` are both present or both absent in
    /// every parsed leaf.
    pub evr: Option<String>,
}

impl MacroCapability {
    /// Parse one plain macro-bearing capability string.
    /// `None` is unparsable: a literal capability with no
    /// macro segment (that is [`Capability`]), a rich
    /// (boolean) dependency, a malformed name or EVR
    /// atom, an operator with no EVR, or an EVR with no
    /// operator.
    pub fn parse(text: &str) -> Option<Self> {
        let tokens = tokenize(text.trim());
        let words: Vec<&str> = tokens
            .iter()
            .map(|token| match token {
                Token::Word(word) => Some(*word),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        let (name, op, evr) = match words.as_slice() {
            [name] => (*name, None, None),
            [name, op, evr] => (*name, Some(CapabilityOp::parse(op)?), Some(*evr)),
            _ => return None,
        };
        Self::from_parts(name, op, evr)
    }

    fn from_parts(name: &str, op: Option<CapabilityOp>, evr: Option<&str>) -> Option<Self> {
        if matches!(
            name,
            "and" | "or" | "with" | "without" | "if" | "else" | "unless" | "not"
        ) || invented_zypp_base(name)
        {
            return None;
        }
        let name_macro = macro_name_atom(name)?;
        let evr_macro = match evr {
            Some(evr) => macro_evr_atom(evr)?,
            None => false,
        };
        if !name_macro && !evr_macro {
            return None;
        }
        Some(Self {
            name: name.to_string(),
            op,
            evr: evr.map(str::to_string),
        })
    }
}

impl fmt::Display for MacroCapability {
    /// The canonical rendering: `name` or `name op evr`,
    /// the atoms as written and the bound normalised. A
    /// hand-built mismatched bound renders both parts as
    /// written, text [`MacroCapability::parse`] refuses,
    /// never the bare name with the bound dropped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.op, &self.evr) {
            (Some(op), Some(evr)) => write!(f, "{} {op} {evr}", self.name),
            (Some(op), None) => write!(f, "{} {op}", self.name),
            (None, Some(evr)) => write!(f, "{} {evr}", self.name),
            (None, None) => f.write_str(&self.name),
        }
    }
}

/// Whether a name atom is well-formed, and whether it
/// carries a macro segment. The literal segments judge
/// in the recorded capability grammar with each macro
/// construct standing as one atom segment, so
/// `%{name}-devel`, `pkgconfig(%{foo})`, and
/// `/usr/%{libdir}/foo` record while a literal segment
/// outside the charset refuses. A leading macro segment
/// before a `/` stands as a path prefix (`%{bindir}/foo`
/// is a file capability once expanded), never as a
/// relative path.
fn macro_name_atom(name: &str) -> Option<bool> {
    let (substituted, macro_segments) = substitute_macro_atom(name, "x")?;
    let substituted = match substituted.strip_prefix("x/") {
        Some(rest) if name.starts_with('%') => format!("/x/{rest}"),
        _ => substituted,
    };
    valid_capability_name(&substituted).then_some(macro_segments > 0)
}

/// Whether an EVR atom is well-formed, and whether it
/// carries a macro segment. The literal segments judge
/// as an EVR with each macro construct standing as one
/// atom segment, so `%{version}`, `1.0%{?dist}`, and
/// `%{epoch}:%{version}-%{release}` record while a
/// second separator or an empty component refuses.
fn macro_evr_atom(evr: &str) -> Option<bool> {
    let (substituted, macro_segments) = substitute_macro_atom(evr, "0")?;
    Evr::parse(&substituted).map(|_| macro_segments > 0)
}

/// One atom with every macro construct replaced by
/// `placeholder`, and the count of macro segments it
/// carried. `None` is a malformed atom: an empty atom, a
/// literal `%` forming no construct, an escaped or
/// parameter or unsupported construct, an unclosed or
/// inexact span, a brace argument carrying dependency
/// structure, a definition keyword, or an atom made of
/// conditional constructs alone, which can expand to
/// nothing and names no capability. A conditional
/// construct records as a segment of a larger atom,
/// beside literal text or an unconditional construct.
fn substitute_macro_atom(atom: &str, placeholder: &str) -> Option<(String, usize)> {
    if atom.is_empty() {
        return None;
    }
    let mut substituted = String::with_capacity(atom.len());
    let mut macro_segments = 0usize;
    let mut unconditional = false;
    let mut literal = false;
    let mut budget = atom.len().saturating_mul(8).saturating_add(4096);
    let mut at = 0usize;
    while at < atom.len() {
        if atom.as_bytes()[at] == b'%' {
            let escapes = atom[..at].bytes().rev().take_while(|b| *b == b'\\').count();
            if escapes % 2 == 1 {
                return None;
            }
            let construct = parse_macro_construct_with_budget(atom, at, &mut budget)?;
            unconditional |= macro_segment(&construct, 0)?;
            macro_segments += 1;
            substituted.push_str(placeholder);
            at = construct.span.end;
            continue;
        }
        let ch = atom[at..].chars().next().expect("char boundary");
        literal = true;
        substituted.push(ch);
        at += ch.len_utf8();
    }
    if macro_segments > 0 && !unconditional && !literal {
        return None;
    }
    Some((substituted, macro_segments))
}

/// Whether one macro construct records as an atom
/// segment, and whether it is unconditional: a plain or
/// brace invocation, an expression, or a shell
/// construct, closed and exact, with no definition
/// keyword and no brace argument carrying dependency
/// structure. Escaped, parameter, unsupported, and
/// non-construct `%` forms name no segment. The one
/// judgement for a construct in an atom and for a
/// construct nested in a brace argument, so the two
/// positions never drift.
fn macro_segment(construct: &MacroConstruct<'_>, depth: usize) -> Option<bool> {
    if depth > MAX_DEPTH || !construct.closed || !construct.exact {
        return None;
    }
    match &construct.kind {
        MacroConstructKind::Plain {
            name, conditional, ..
        } => {
            if conditional.is_none() && definition_keyword(name) {
                return None;
            }
            Some(conditional.is_none())
        }
        MacroConstructKind::Brace {
            name,
            conditional,
            argument,
            ..
        } => {
            if conditional.is_none() && definition_keyword(name) {
                return None;
            }
            if let Some(argument) = argument {
                // A whitespace-separated argument is an
                // invocation with arguments, not one atom
                // segment; a colon argument records only
                // when it carries no dependency structure
                // of its own.
                if argument.separator != MacroArgumentSeparator::Colon
                    || (conditional.is_none() && argument.text.is_empty())
                    || !valid_macro_argument(argument.text, depth + 1)
                {
                    return None;
                }
            }
            Some(conditional.is_none())
        }
        MacroConstructKind::Shell | MacroConstructKind::Expression => Some(true),
        MacroConstructKind::Escaped
        | MacroConstructKind::Parameter { .. }
        | MacroConstructKind::Unsupported
        | MacroConstructKind::Other => None,
    }
}

/// A definition keyword in dependency position: the
/// construct defines or loads a macro, it invokes none,
/// so it names no capability atom. The conditional form
/// is the generic conditional value form and records as
/// a conditional segment instead.
fn definition_keyword(name: &str) -> bool {
    matches!(name, "define" | "global" | "undefine" | "load" | "include")
}

/// Whether a brace argument carries no dependency
/// structure: no whitespace, alternative, list, comment,
/// or comparison spelling in its literal text, and every
/// nested construct a well-formed atom segment of its
/// own. The argument stands as written inside the atom;
/// judging it here is what keeps a conditional value
/// spelling a whole dependency (`%{?foo:bar >= 1}`) from
/// recording as one leaf.
fn valid_macro_argument(argument: &str, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let mut budget = argument.len().saturating_mul(8).saturating_add(4096);
    let mut at = 0usize;
    while at < argument.len() {
        if argument.as_bytes()[at] == b'%' {
            let escapes = argument[..at]
                .bytes()
                .rev()
                .take_while(|b| *b == b'\\')
                .count();
            if escapes % 2 == 1 {
                return false;
            }
            let Some(construct) = parse_macro_construct_with_budget(argument, at, &mut budget)
            else {
                return false;
            };
            if macro_segment(&construct, depth).is_none() {
                return false;
            }
            at = construct.span.end;
            continue;
        }
        let ch = argument[at..].chars().next().expect("char boundary");
        if ch.is_whitespace()
            || matches!(
                ch,
                '|' | ',' | ';' | '#' | '<' | '>' | '=' | '!' | '"' | '\'' | '\\'
            )
        {
            return false;
        }
        at += ch.len_utf8();
    }
    true
}

/// The dependency tag a dependency text was recorded
/// under. The pre-boolean zypp spellings mean different
/// things per tag, so conversion reads the tag; every
/// other tag, known or not, reads plain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DependencyTag {
    /// `Provides:`
    Provides,
    /// `Requires:` and its qualified forms.
    Requires,
    /// `BuildRequires:` and its obsolete `BuildPreReq:`
    /// spelling.
    BuildRequires,
    /// `Conflicts:`
    Conflicts,
    /// `Obsoletes:`
    Obsoletes,
    /// `Recommends:`
    Recommends,
    /// `Suggests:`
    Suggests,
    /// `Supplements:`
    Supplements,
    /// `Enhances:`
    Enhances,
    /// Any other tag: no zypp conversion.
    Other,
}

impl DependencyTag {
    /// Read a tag name, case-insensitively, ignoring a
    /// qualifier (`Requires(post)` reads as `Requires`).
    pub fn from_name(name: &str) -> Self {
        let base = name.split('(').next().unwrap_or(name).trim();
        match base.to_ascii_lowercase().as_str() {
            "provides" => Self::Provides,
            "requires" | "prereq" | "orderwithrequires" => Self::Requires,
            "buildrequires" | "buildprereq" => Self::BuildRequires,
            "conflicts" => Self::Conflicts,
            "obsoletes" => Self::Obsoletes,
            "recommends" => Self::Recommends,
            "suggests" => Self::Suggests,
            "supplements" => Self::Supplements,
            "enhances" => Self::Enhances,
            _ => Self::Other,
        }
    }
}

/// A zypp namespace a namespace dependency reads
/// against: installed hardware, the selected language,
/// a needed filesystem, or a package split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NamespaceKind {
    /// `modalias(...)`
    Modalias,
    /// `language(...)`
    Language,
    /// `filesystem(...)`
    Filesystem,
    /// The supplement a split-provides generates.
    SplitProvides,
    /// `namespace:otherproviders(...)` inside a rich
    /// dependency; the bare spelling in `Conflicts`
    /// records as its own node instead.
    OtherProviders,
}

impl NamespaceKind {
    fn name(self) -> &'static str {
        match self {
            Self::Modalias => "modalias",
            Self::Language => "language",
            Self::Filesystem => "filesystem",
            Self::SplitProvides => "splitprovides",
            Self::OtherProviders => "otherproviders",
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
#[non_exhaustive]
pub enum RichDependency {
    /// A plain capability.
    Capability(Capability),
    /// A macro-bearing capability leaf, atoms unexpanded.
    /// Distinct from the literal leaf in every position,
    /// rich operands included, so a consumer judging
    /// literal shapes refuses it whole instead of reading
    /// macro text as a recorded name or EVR.
    MacroCapability(MacroCapability),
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
    /// `otherproviders(sym)` in `Conflicts`: every other
    /// provider of the symbol excluded, the recording
    /// package itself excepted. Distinct from the plain
    /// symbol, which would conflict with itself included.
    OtherProviders(Box<Capability>),
    /// A zypp namespace dependency, recorded
    /// `modalias(...)`/`language(...)`/`filesystem(...)`
    /// in `Supplements` or inside a rich dependency, and
    /// rendering in the solver's `namespace:` form.
    Namespace {
        /// Which namespace reads the value.
        kind: NamespaceKind,
        /// The value inside the parentheses, as recorded.
        value: String,
    },
    /// `locale(pkg:lang;...)` in `Provides`: the form
    /// that generates a supplement on the package and
    /// the selected language. Without a package the
    /// languages alone are recorded.
    Locale {
        /// The package the languages belong to, if named.
        package: Option<Box<Capability>>,
        /// The language codes, as recorded.
        languages: Vec<String>,
    },
    /// `pkg:/file` in `Provides`: the split-provides
    /// form that generates a supplement for the split.
    SplitProvides {
        /// The package the file was split from.
        package: Box<Capability>,
        /// The split-off file path.
        file: String,
    },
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
        Self::parse_tagged(DependencyTag::Other, text)
    }

    /// Parse one dependency text recorded under `tag`.
    /// The zypp spellings convert only where libsolv
    /// reads them: `packageand` and the namespace
    /// spellings in `Supplements`, `otherproviders` in
    /// `Conflicts`, `locale` and split-provides in
    /// `Provides`; inside a rich dependency only the
    /// namespace spellings recurse, in any tag.
    pub fn parse_tagged(tag: DependencyTag, text: &str) -> Option<Self> {
        let tokens = tokenize(text);
        // A top-level `|` makes the whole text a rich
        // level, namespace operands included.
        let mut depth = 0i32;
        let rich = tokens.iter().any(|token| match token {
            Token::Open => {
                depth += 1;
                false
            }
            Token::Close => {
                depth -= 1;
                false
            }
            Token::Pipe => depth == 0,
            _ => false,
        });
        let mut parser = Parser {
            tokens,
            pos: 0,
            tag,
        };
        let first = parser.operand(0, rich)?;
        // The old alternative spelling needs no
        // parentheses: `a | b | c` is one `or` chain.
        let dependency = if parser.peek() == Some(Token::Pipe) {
            let mut sides = vec![first];
            while parser.peek() == Some(Token::Pipe) {
                parser.pos += 1;
                sides.push(parser.operand(0, true)?);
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
    /// text order, across all branches. A macro-bearing
    /// leaf names no literal capability and is not
    /// walked here; [`RichDependency::macro_capabilities`]
    /// names those leaves, so a consumer judging literal
    /// shapes can refuse a macro-bearing tree whole
    /// instead of judging the literal branches alone.
    pub fn capabilities(&self) -> impl Iterator<Item = &Capability> {
        fn collect<'a>(dependency: &'a RichDependency, out: &mut Vec<&'a Capability>) {
            match dependency {
                RichDependency::Capability(cap) => out.push(cap),
                RichDependency::MacroCapability(_) => {}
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
                RichDependency::OtherProviders(cap) => out.push(cap),
                RichDependency::Namespace { .. } => {}
                RichDependency::Locale { package, .. } => {
                    if let Some(package) = package {
                        out.push(package);
                    }
                }
                RichDependency::SplitProvides { package, .. } => out.push(package),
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

    /// Every macro-bearing leaf a parsed dependency
    /// carries, in text order, across all branches.
    pub fn macro_capabilities(&self) -> impl Iterator<Item = &MacroCapability> {
        fn collect<'a>(dependency: &'a RichDependency, out: &mut Vec<&'a MacroCapability>) {
            match dependency {
                RichDependency::MacroCapability(cap) => out.push(cap),
                RichDependency::Capability(_)
                | RichDependency::OtherProviders(_)
                | RichDependency::Namespace { .. }
                | RichDependency::Locale { .. }
                | RichDependency::SplitProvides { .. }
                | RichDependency::Depreferred(_) => {}
                RichDependency::Group(inner) | RichDependency::Not(inner) => {
                    collect(inner, out);
                }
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

    /// The supplement a `Provides` form generates, when
    /// this node is one: `locale(pkg:de)` supplements on
    /// the package and the language, `locale(de;fr)` on
    /// either language, and a split-provides on its
    /// namespace. Every other node generates none.
    pub fn generated_supplement(&self) -> Option<RichDependency> {
        fn language(code: &str) -> RichDependency {
            RichDependency::Namespace {
                kind: NamespaceKind::Language,
                value: code.to_string(),
            }
        }
        match self {
            RichDependency::Locale { package, languages } => {
                let mut sides: Vec<RichDependency> =
                    languages.iter().map(|code| language(code)).collect();
                let languages = match sides.len() {
                    0 => return None,
                    1 => sides.pop().expect("one language"),
                    _ => RichDependency::Or(sides),
                };
                Some(match package {
                    Some(package) => RichDependency::And(vec![
                        RichDependency::Capability((**package).clone()),
                        languages,
                    ]),
                    None => languages,
                })
            }
            RichDependency::SplitProvides { package, file } => {
                if package.op.is_some() || package.evr.is_some() {
                    return None;
                }
                Some(RichDependency::Namespace {
                    kind: NamespaceKind::SplitProvides,
                    value: format!("{}:{file}", package.name),
                })
            }
            _ => None,
        }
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
            Self::MacroCapability(cap) => write!(f, "{cap}"),
            Self::Group(inner) => write!(f, "({inner})"),
            Self::And(sides) => chain(f, sides, "and"),
            Self::Or(sides) => chain(f, sides, "or"),
            Self::With(sides) => chain(f, sides, "with"),
            Self::Without(left, right) => write!(f, "({left} without {right})"),
            Self::Not(inner) => write!(f, "(not {inner})"),
            Self::OtherProviders(cap) => write!(f, "otherproviders({cap})"),
            Self::Namespace { kind, value } => {
                write!(f, "namespace:{}({value})", kind.name())
            }
            Self::Locale { package, languages } => match package {
                Some(package) => write!(f, "locale({package}:{})", languages.join(";")),
                None => write!(f, "locale({})", languages.join(";")),
            },
            Self::SplitProvides { package, file } => {
                write!(f, "{package}:{file}")
            }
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

/// Split one dependency tag value into its dep
/// expressions: RPM lists are comma- or
/// whitespace-separated (`a, b >= 1.0`, `a b`), a version
/// bound belongs to the dep before it, a parenthesised
/// boolean dep and a macro span stay whole (a comma or
/// space inside either never splits, the `%[...]`
/// expression form included), and an unparenthesised
/// boolean keyword or a top-level `|`, spaced or
/// attached to either side, joins its sides into the
/// one expression it spells. An empty comma segment
/// stays as an empty expression, never skipped: the list
/// as written is malformed there, and skipping it would
/// read the list as well-formed. A trailing comment names
/// no dependency: the first `#` that begins a token ends
/// the value, as in a spec tag line, while a `#` inside a
/// token (`foo#bar`) is value text. A value that is empty,
/// whitespace only, or comment only names no dependency
/// and splits to no expressions. Each expression parses
/// through [`RichDependency::parse_tagged`].
pub fn split_dependency_list(value: &str) -> Vec<String> {
    // The comment rule mirrors the spec tag reader, so a
    // caller handing over a raw tag value and a caller
    // handing over the reader's stripped value split the
    // same list.
    let value = match value
        .char_indices()
        .find(|(at, c)| *c == '#' && (*at == 0 || value[..*at].ends_with(char::is_whitespace)))
    {
        Some((at, _)) => value[..at].trim_end(),
        None => value,
    };
    if value.trim().is_empty() {
        return Vec::new();
    }
    // Phase one: split on top-level commas, tracking paren
    // and brace depth so a comma inside a boolean dep, a
    // namespace spelling (`modalias(of:N*T*Cqcom,msm8996*)`),
    // or a macro body (`%{?foo:bar, baz}`) never splits.
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut at = 0usize;
    // One quote-simulation budget over every construct
    // in the value, as a whole-line scan sizes it: a
    // quoted closer in each otherwise resets the budget
    // per construct and rescans the remaining suffix,
    // quadratic on a quoted-closer chain.
    let mut budget = value.len().saturating_mul(8).saturating_add(4096);
    while at < value.len() {
        if let Some(end) = macro_span_end(value, at, &mut budget) {
            current.push_str(&value[at..end]);
            at = end;
            continue;
        }
        let ch = value[at..].chars().next().expect("char boundary");
        match ch {
            '(' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => segments.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
        at += ch.len_utf8();
    }
    segments.push(current);
    // Phase two: within a segment, group whitespace tokens
    // into expressions. A version operator and its EVR
    // belong to the dep before them, glued or spaced; a
    // boolean keyword, `|`, or a leading `!`/`-` joins the
    // sides it operates on; parenthesised and macro tokens
    // stay whole.
    let mut expressions: Vec<String> = Vec::new();
    for segment in segments {
        if segment.trim().is_empty() {
            expressions.push(String::new());
            continue;
        }
        let mut tokens: Vec<String> = Vec::new();
        let mut token = String::new();
        let mut depth = 0usize;
        let mut at = 0usize;
        let mut budget = segment.len().saturating_mul(8).saturating_add(4096);
        while at < segment.len() {
            if let Some(end) = macro_span_end(&segment, at, &mut budget) {
                token.push_str(&segment[at..end]);
                at = end;
                continue;
            }
            let ch = segment[at..].chars().next().expect("char boundary");
            match ch {
                '(' | '{' => {
                    depth += 1;
                    token.push(ch);
                }
                ')' | '}' => {
                    depth = depth.saturating_sub(1);
                    token.push(ch);
                }
                _ if ch.is_whitespace() && depth == 0 => {
                    if !token.is_empty() {
                        tokens.push(std::mem::take(&mut token));
                    }
                }
                _ => token.push(ch),
            }
            at += ch.len_utf8();
        }
        if !token.is_empty() {
            tokens.push(token);
        }
        let mut expression = String::new();
        let mut join_next = false;
        for token in tokens {
            let joins = join_next
                || is_version_operator(&token)
                || token_starts_with_operator(&token)
                || expression_ends_with_operator(&expression)
                // A top-level pipe attached to either side
                // (`a| b`, `a |b`) is the same operator
                // token the rich grammar tokenises, so it
                // joins its sides like the spaced form.
                || token.starts_with('|')
                || expression.ends_with('|')
                || matches!(
                    token.as_str(),
                    "|" | "and" | "or" | "with" | "without" | "if" | "else" | "unless" | "not"
                );
            if !expression.is_empty() && !joins {
                expressions.push(std::mem::take(&mut expression));
            }
            if !expression.is_empty() {
                expression.push(' ');
            }
            // The next token joins when this one is an
            // operator awaiting its operand: a version
            // operator its EVR, a boolean keyword or `|`
            // its right side, a bare `!`/`-` its operand.
            join_next = is_version_operator(&token)
                || matches!(
                    token.as_str(),
                    "|" | "!"
                        | "-"
                        | "and"
                        | "or"
                        | "with"
                        | "without"
                        | "if"
                        | "else"
                        | "unless"
                        | "not"
                );
            expression.push_str(&token);
        }
        if !expression.is_empty() {
            expressions.push(expression);
        }
    }
    expressions
}

/// The end of the macro construct at byte offset `at`,
/// when one stands there: the whole span is macro text,
/// so a comma or space inside it (the `%[...]`
/// expression form above all, whose brackets neither
/// splitting pass tracks) is never a list separator.
/// A backslash-escaped `\%` opens no construct, and a
/// `%` forming no construct (`%1`, a trailing `%`)
/// spans nothing; both read as ordinary text. The
/// two-byte `%%` and `%-` forms span their pair, which
/// carries no separator either way. `budget` is the
/// caller's shared quote-simulation budget over the
/// whole walk, so adjacent constructs stay linear; a
/// span the budget cannot cover reads longer, swallowing
/// separators into one unjudged entry, never splitting
/// inside a span.
fn macro_span_end(text: &str, at: usize, budget: &mut usize) -> Option<usize> {
    if text.as_bytes().get(at) != Some(&b'%') {
        return None;
    }
    let escapes = text[..at].bytes().rev().take_while(|b| *b == b'\\').count();
    if escapes % 2 == 1 {
        return None;
    }
    let construct = parse_macro_construct_with_budget(text, at, budget)?;
    (construct.span.end > at + 1).then_some(construct.span.end)
}

/// A version comparison operator token, the old SUSE
/// spellings included: it binds the EVR after it to the
/// dep before it.
fn is_version_operator(token: &str) -> bool {
    matches!(
        token,
        "<" | "<=" | "=" | "==" | ">" | ">=" | "!=" | "<>" | "=>" | "=<"
    )
}

/// An operator glued to its EVR (`>=2.0`): the token
/// continues the dep before it.
fn token_starts_with_operator(token: &str) -> bool {
    token.starts_with(['<', '>', '=']) || token.starts_with("!=")
}

/// The dep so far ends with a glued operator (`bar>=`):
/// the next token is its EVR, never a dep of its own. A
/// trailing `!` is negation awaiting its operand only
/// when it stands alone, which the join rule reads.
fn expression_ends_with_operator(expression: &str) -> bool {
    expression.ends_with(['<', '>', '='])
}

/// Split dependency text into parenthesis and word
/// tokens. A parenthesis at a token start is a boolean
/// group; parentheses inside a word are the capability
/// name's own (`pkgconfig(foo)`, `libfoo.so.1()(64bit)`)
/// and stay in the word, balanced or not - the name
/// grammar judges them. A `)` that closes no name group
/// ends the word and is the boolean group's close. A
/// macro construct inside a word stays whole, spaces,
/// pipes, and parentheses in its span included, so a
/// macro atom is one word for the leaf grammar to judge
/// and a construct interior never reads as boolean
/// structure; an unclosed construct swallows the rest
/// of the text into its word and refuses there, never
/// splitting into pieces that could parse apart.
fn tokenize(text: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut budget = text.len().saturating_mul(8).saturating_add(4096);
    let mut at = 0usize;
    while at < text.len() {
        let c = text[at..].chars().next().expect("char boundary");
        if c.is_whitespace() {
            at += c.len_utf8();
            continue;
        }
        match c {
            '(' => {
                tokens.push(Token::Open);
                at += 1;
            }
            ')' => {
                tokens.push(Token::Close);
                at += 1;
            }
            '|' => {
                tokens.push(Token::Pipe);
                at += 1;
            }
            // `!(...)` negates a group; a `!` before a word
            // stays in the word, where the operand grammar
            // judges `!foo` against `!=` and `!!foo`.
            '!' if text[at + 1..].starts_with('(') => {
                tokens.push(Token::Bang);
                at += 1;
            }
            _ => {
                let start = at;
                let mut depth = 0i32;
                while at < text.len() {
                    if let Some(end) = macro_span_end(text, at, &mut budget) {
                        at = end;
                        continue;
                    }
                    let c = text[at..].chars().next().expect("char boundary");
                    if c.is_whitespace() {
                        break;
                    }
                    match c {
                        '|' if depth == 0 => break,
                        '(' => depth += 1,
                        ')' if depth == 0 => break,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    at += c.len_utf8();
                }
                tokens.push(Token::Word(&text[start..at]));
            }
        }
    }
    tokens
}

struct Parser<'a> {
    tokens: Vec<Token<'a>>,
    pos: usize,
    tag: DependencyTag,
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
    fn operand(&mut self, depth: usize, rich: bool) -> Option<RichDependency> {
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
                self.negated(depth)
            }
            Token::Word(word) => {
                self.pos += 1;
                // The old spellings carry their prefix in
                // the word: `!foo` negates the leaf, `-foo`
                // deprecates it in ranking. A doubled or
                // dangling prefix names no capability and
                // refuses through the name grammar.
                if let Some(name) = word.strip_prefix('!') {
                    // Negation is a rich level: namespace
                    // spellings convert under it exactly as
                    // inside parentheses, so `!foo` and
                    // `(not foo)` stay the same node.
                    // A tag-converting spelling under `!` has no negated form in
                    // the rich grammar (only namespace
                    // spellings recurse there), so it fails
                    // closed instead of recording dead plain.
                    if tag_spelling_attempted(self.tag, name) {
                        return None;
                    }
                    let inner = self.leaf(name, true)?;
                    return Some(RichDependency::Not(Box::new(inner)));
                }
                if let Some(name) = word.strip_prefix('-') {
                    // Depreferred ranks a plain name; a
                    // spelling that converts in this tag, or
                    // a namespace spelling, has no ranking
                    // form and fails closed.
                    if attempted_base(name, &["modalias", "language", "filesystem"])
                        || name.starts_with("namespace:")
                        || tag_spelling_attempted(self.tag, name)
                    {
                        return None;
                    }
                    let leaf = self.capability(name)?;
                    return Some(RichDependency::Depreferred(Box::new(leaf)));
                }
                self.leaf(word, rich)
            }
            _ => None,
        }
    }

    /// A negated operand, shared by `!(...)` and
    /// `(not ...)`: a tag-converting spelling has no
    /// negated form in the rich grammar (only namespace
    /// spellings recurse there), so it fails closed
    /// instead of recording dead plain — looking through
    /// single-operand `Group` wrappers, so parenthesising
    /// the spelling cannot smuggle it past the check.
    /// Genuine boolean operands (`!(a or b)`) stay valid.
    fn negated(&mut self, depth: usize) -> Option<RichDependency> {
        let inner = self.operand(depth, true)?;
        let mut unwrapped = &inner;
        while let RichDependency::Group(grouped) = unwrapped {
            unwrapped = grouped;
        }
        // The leaf name judges the same literal or
        // macro-bearing: parenthesising a converting
        // spelling with a macro operand smuggles it past
        // the check exactly as the literal spelling does.
        let leaf_name = match unwrapped {
            RichDependency::Capability(capability) => Some(capability.name.as_str()),
            RichDependency::MacroCapability(capability) => Some(capability.name.as_str()),
            _ => None,
        };
        if leaf_name.is_some_and(|name| tag_spelling_attempted(self.tag, name)) {
            return None;
        }
        Some(RichDependency::Not(Box::new(inner)))
    }

    /// One leaf operand under `name`. Inside a rich
    /// dependency only the namespace spellings convert;
    /// at the top level the tag decides. A converted
    /// spelling carries no bound of its own: an operator
    /// after one is malformed text.
    fn leaf(&mut self, name: &str, rich: bool) -> Option<RichDependency> {
        let converted = if rich {
            namespace_spelling(name)
        } else {
            match self.tag {
                DependencyTag::Supplements => {
                    packageand_spelling(name).or_else(|| namespace_spelling(name))
                }
                DependencyTag::Conflicts => otherproviders_spelling(name),
                DependencyTag::Provides => {
                    locale_spelling(name).or_else(|| splitprovides_spelling(name))
                }
                _ => None,
            }
        };
        if converted.is_none() {
            // A spelling in the tag that converts it, but
            // malformed, fails closed: it never falls back
            // to the plain recorded name.
            let attempted: &[&str] = if rich {
                &[
                    "modalias(",
                    "language(",
                    "filesystem(",
                    "namespace:modalias(",
                    "namespace:language(",
                    "namespace:filesystem(",
                    "namespace:splitprovides(",
                    "namespace:otherproviders(",
                ]
            } else {
                match self.tag {
                    DependencyTag::Supplements => &[
                        "packageand(",
                        "modalias(",
                        "language(",
                        "filesystem(",
                        "namespace:modalias(",
                        "namespace:language(",
                        "namespace:filesystem(",
                        "namespace:splitprovides(",
                        "namespace:otherproviders(",
                    ],
                    DependencyTag::Conflicts => &["otherproviders("],
                    DependencyTag::Provides => &["locale("],
                    _ => &[],
                }
            };
            if attempted.iter().any(|base| name.starts_with(base)) {
                return None;
            }
        }
        if let Some(dependency) = converted {
            if matches!(self.peek(), Some(Token::Word(word))
                if word.starts_with(['<', '>', '=', '!']))
            {
                return None;
            }
            return Some(dependency);
        }
        // A macro-bearing split-provides spelling in
        // `Provides` attempts the converting form, whose
        // generated supplement no unexpanded atom can
        // judge: it fails closed there, exactly as a
        // macro `locale(...)` operand does, instead of
        // recording as a plain leaf. In every other tag
        // the same text is the plain recorded name and
        // records as the macro leaf.
        if !rich
            && self.tag == DependencyTag::Provides
            && contains_outside_macro(name, ":/")
            && name.contains('%')
        {
            return None;
        }
        self.capability_leaf(name)
    }

    /// The bound after a leaf name, when one stands: an
    /// operator word and its EVR word. An operator-shaped
    /// word that is no recorded operator (`!=`, `<>`) is
    /// malformed text, never a name or a keyword the
    /// level could read past; the old `=>`/`=<` bounds
    /// are recorded operators and convert in
    /// [`CapabilityOp::parse`], over a macro EVR atom
    /// exactly as over a literal EVR.
    fn bound(&mut self) -> Option<(Option<CapabilityOp>, Option<&'a str>)> {
        match self.peek() {
            Some(Token::Word(word)) if CapabilityOp::parse(word).is_some() => {
                self.pos += 1;
                Some((CapabilityOp::parse(word), Some(self.word()?)))
            }
            Some(Token::Word(word)) if word.starts_with(['<', '>', '=', '!']) => None,
            _ => Some((None, None)),
        }
    }

    /// One plain capability leaf under `name`, consuming
    /// an optional bound. A macro-bearing name or EVR
    /// records as the macro leaf, never as the literal
    /// capability; a malformed macro atom refuses whole,
    /// with no literal fallback.
    fn capability_leaf(&mut self, name: &str) -> Option<RichDependency> {
        let (op, evr) = self.bound()?;
        if name.contains('%') || evr.is_some_and(|evr| evr.contains('%')) {
            MacroCapability::from_parts(name, op, evr).map(RichDependency::MacroCapability)
        } else {
            Capability::from_parts(name, op, evr).map(RichDependency::Capability)
        }
    }

    /// One literal capability under `name`, consuming an
    /// optional bound: the depreferred ranking leaf,
    /// which carries no macro form.
    fn capability(&mut self, name: &str) -> Option<Capability> {
        let (op, evr) = self.bound()?;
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
            return self.negated(depth);
        }
        let first = self.operand(depth, true)?;
        // `(a | b)` and `(a or b | c)` are one `or` chain:
        // the old alternative spelling and the keyword
        // name the same operator kind at this level.
        if matches!(self.peek(), Some(Token::Pipe) | Some(Token::Word("or"))) {
            let mut sides = vec![first];
            while matches!(self.peek(), Some(Token::Pipe) | Some(Token::Word("or"))) {
                self.pos += 1;
                sides.push(self.operand(depth, true)?);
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
                    sides.push(self.operand(depth, true)?);
                }
                Some(match keyword {
                    "and" => RichDependency::And(sides),
                    _ => RichDependency::With(sides),
                })
            }
            "without" => {
                self.pos += 1;
                let right = self.operand(depth, true)?;
                Some(RichDependency::Without(Box::new(first), Box::new(right)))
            }
            "if" | "unless" => {
                self.pos += 1;
                let trigger = self.operand(depth, true)?;
                let else_required = if self.peek() == Some(Token::Word("else")) {
                    self.pos += 1;
                    Some(Box::new(self.operand(depth, true)?))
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

/// Whether `name` attempts a spelling with one of
/// `bases`: the base followed by its parenthesis. A
/// plain capability merely sharing the base name
/// (`filesystem`, `locale`) attempts nothing.
fn attempted_base(name: &str, bases: &[&str]) -> bool {
    match name.split_once('(') {
        Some((base, _)) => bases.contains(&base),
        None => false,
    }
}

/// Whether `needle` stands in `name` outside every
/// macro construct: a `:/` inside one macro argument
/// (`%{expand:/usr/bin/bar}`) is macro text, not the
/// split-provides separator, while one beside the
/// construct (`%{pkg}:/usr/bin/bar`) attempts that
/// spelling. An unclosed construct swallows the rest
/// as macro text and refuses in the leaf grammar.
fn contains_outside_macro(name: &str, needle: &str) -> bool {
    let mut budget = name.len().saturating_mul(8).saturating_add(4096);
    let mut at = 0usize;
    while at < name.len() {
        if let Some(end) = macro_span_end(name, at, &mut budget) {
            at = end;
            continue;
        }
        if name[at..].starts_with(needle) {
            return true;
        }
        at += name[at..].chars().next().expect("char boundary").len_utf8();
    }
    false
}

/// Whether the tag converts a spelling `name` attempts:
/// `packageand` in Supplements, `otherproviders` in
/// Conflicts, `locale`/split-provides in Provides.
fn tag_spelling_attempted(tag: DependencyTag, name: &str) -> bool {
    match tag {
        DependencyTag::Supplements => attempted_base(name, &["packageand"]),
        DependencyTag::Conflicts => attempted_base(name, &["otherproviders"]),
        DependencyTag::Provides => {
            attempted_base(name, &["locale"]) || contains_outside_macro(name, ":/")
        }
        _ => false,
    }
}

/// Whether `name` carries an invented zypp base zypp
/// never had; those fail closed in every tag instead of
/// recording as a plain leaf nothing provides.
fn invented_zypp_base(name: &str) -> bool {
    match name.split_once('(') {
        Some((base, _)) => matches!(base, "packageor" | "packagenot" | "packagewith"),
        None => false,
    }
}

/// The single parenthesised group of a `base(...)`
/// spelling, when the group closes the name.
fn spelling_group<'a>(name: &'a str, base: &str) -> Option<&'a str> {
    name.strip_prefix(base)?
        .strip_prefix('(')?
        .strip_suffix(')')
}

/// A plain-name operand of a zypp spelling: a recorded
/// capability name with no bound and no nested zypp
/// spelling of its own.
fn plain_operand(text: &str) -> Option<Capability> {
    let base = text.split('(').next().unwrap_or(text);
    if matches!(base, "packageand" | "otherproviders") {
        return None;
    }
    Capability::from_parts(text, None, None)
}

/// `packageand(a:b:c)` in `Supplements`: an `and` over
/// the plain-name operands, empty operands skipped and
/// a `pattern:foo` operand kept whole. One surviving
/// operand is that dependency alone; none is malformed.
fn packageand_spelling(name: &str) -> Option<RichDependency> {
    let inner = spelling_group(name, "packageand")?;
    let mut segments: Vec<&str> = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (at, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ':' if depth == 0 => {
                segments.push(&inner[start..at]);
                start = at + 1;
            }
            _ => {}
        }
        if depth < 0 {
            return None;
        }
    }
    if depth != 0 {
        return None;
    }
    segments.push(&inner[start..]);
    let mut operands: Vec<RichDependency> = Vec::new();
    let mut segments = segments.into_iter().peekable();
    while let Some(segment) = segments.next() {
        if segment.is_empty() {
            continue;
        }
        // `pattern:foo` is one operand: the colon after
        // `pattern` is the operand's own, not a separator.
        let operand = if segment == "pattern" || segment == "namespace" {
            match segments.next() {
                Some(rest) if !rest.is_empty() => format!("{segment}:{rest}"),
                // A trailing `namespace` segment is the
                // plain operand; `pattern:` with nothing
                // after it is malformed.
                None if segment == "namespace" => segment.to_string(),
                _ => return None,
            }
        } else {
            segment.to_string()
        };
        // A namespace operand converts as it does inside
        // a rich dependency; the rest are plain names.
        operands.push(match namespace_spelling(&operand) {
            Some(node) => node,
            // A malformed namespace operand fails closed,
            // never records as a plain leaf.
            None if attempted_base(&operand, &["modalias", "language", "filesystem"])
                || operand.starts_with("namespace:") =>
            {
                return None;
            }
            None => RichDependency::Capability(plain_operand(&operand)?),
        });
    }
    match operands.len() {
        0 => None,
        1 => operands.pop(),
        _ => Some(RichDependency::And(operands)),
    }
}

/// `otherproviders(sym)` in `Conflicts`.
fn otherproviders_spelling(name: &str) -> Option<RichDependency> {
    let inner = spelling_group(name, "otherproviders")
        .or_else(|| spelling_group(name, "namespace:otherproviders"))?;
    Some(RichDependency::OtherProviders(Box::new(plain_operand(
        inner,
    )?)))
}

/// A namespace spelling, recorded bare
/// (`modalias(...)`) or in the solver's `namespace:`
/// form. The value grammar is each namespace's own.
fn namespace_spelling(name: &str) -> Option<RichDependency> {
    let (kind, value) = [
        (NamespaceKind::Modalias, "modalias"),
        (NamespaceKind::Language, "language"),
        (NamespaceKind::Filesystem, "filesystem"),
    ]
    .into_iter()
    .find_map(|(kind, base)| {
        spelling_group(name, base)
            .or_else(|| spelling_group(name, &format!("namespace:{base}")))
            .map(|value| (kind, value))
    })
    .or_else(|| {
        // The solver forms with no bare spelling: read
        // back only in the `namespace:` form they render.
        [
            (NamespaceKind::SplitProvides, "splitprovides"),
            (NamespaceKind::OtherProviders, "otherproviders"),
        ]
        .into_iter()
        .find_map(|(kind, base)| {
            spelling_group(name, &format!("namespace:{base}")).map(|value| (kind, value))
        })
    })?;
    let valid = match kind {
        NamespaceKind::Modalias => {
            !value.is_empty()
                && balanced_parens(value)
                && value.chars().any(|c| c.is_ascii_alphanumeric() || c == '*')
                && value.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(
                            c,
                            ':' | '*'
                                | '?'
                                | '['
                                | ']'
                                | '!'
                                | '.'
                                | '_'
                                | '-'
                                | '+'
                                | '/'
                                | '@'
                                | ','
                                | '('
                                | ')'
                        )
                })
        }
        NamespaceKind::Language => value.split(';').all(valid_language_code),
        NamespaceKind::Filesystem => {
            value
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '+'))
        }
        NamespaceKind::SplitProvides => splitprovides_spelling(value).is_some(),
        NamespaceKind::OtherProviders => plain_operand(value).is_some(),
    };
    if !valid {
        return None;
    }
    Some(RichDependency::Namespace {
        kind,
        value: value.to_string(),
    })
}

/// One language code as `language(...)` and `locale(...)`
/// record it: `de`, `zh_CN`, `sr@Latn`.
fn valid_language_code(code: &str) -> bool {
    code.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '.' | '-'))
}

/// `locale(pkg:lang;...)` or `locale(lang;...)` in
/// `Provides`.
fn locale_spelling(name: &str) -> Option<RichDependency> {
    let inner = spelling_group(name, "locale")?;
    let (package, languages) = match inner.split_once(':') {
        Some((package, languages)) => (Some(Box::new(plain_operand(package)?)), languages),
        None => (None, inner),
    };
    let languages: Vec<String> = languages.split(';').map(str::to_string).collect();
    if !languages.iter().all(|code| valid_language_code(code)) {
        return None;
    }
    Some(RichDependency::Locale { package, languages })
}

/// `pkg:/file` in `Provides`: the split-provides form.
fn splitprovides_spelling(name: &str) -> Option<RichDependency> {
    let (package, path) = name.split_once(":/")?;
    let file = format!("/{path}");
    // A macro-bearing file generates no judgeable
    // supplement: the converting form refuses it, and
    // the leaf grammar records or refuses the atom.
    if file.contains('%') || !valid_capability_path(&file) || !balanced_parens(&file) {
        return None;
    }
    Some(RichDependency::SplitProvides {
        package: Box::new(plain_operand(package)?),
        file,
    })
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
        // The `pattern:foo` capability zypp records for a
        // pattern, kept whole as a plain name.
        if let Some(rest) = name.strip_prefix("pattern:") {
            return valid_base(rest);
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
    fn split_dependency_list_empty_and_comment_contract() {
        // Empty, whitespace-only, and comment-only values
        // name no dependency.
        for value in ["", "   ", "# note", "  # note"] {
            assert_eq!(
                split_dependency_list(value),
                Vec::<String>::new(),
                "{value:?}"
            );
        }
        // A trailing comment ends the value; a `#` inside a
        // token is value text and does not hide the comment
        // after it.
        assert_eq!(split_dependency_list("a # note"), ["a"]);
        assert_eq!(
            split_dependency_list("a, b >= 1.0 # note"),
            ["a", "b >= 1.0"]
        );
        assert_eq!(split_dependency_list("foo#bar"), ["foo#bar"]);
        assert_eq!(split_dependency_list("foo#bar # note"), ["foo#bar"]);
        // An empty comma segment inside a list stays: the
        // list as written is malformed there.
        assert_eq!(split_dependency_list("a,,b"), ["a", "", "b"]);
        assert_eq!(split_dependency_list(","), ["", ""]);
    }

    #[test]
    fn split_dependency_list_keeps_macro_span_and_attached_pipe_whole() {
        // An RPM expression bound is one macro span: the
        // spaces (and any comma) inside `%[...]` are the
        // expression's, never list separators, in either
        // splitting pass.
        assert_eq!(
            split_dependency_list("foo >= %[%{major} + 1]"),
            ["foo >= %[%{major} + 1]"]
        );
        assert_eq!(
            split_dependency_list("foo >= %[1, 2], bar"),
            ["foo >= %[1, 2]", "bar"]
        );
        // A top-level pipe attached to either side joins
        // the alternatives into the one expression
        // `parse_tagged` reads as an `Or`.
        for value in ["a| b", "a |b", "a|b", "a | b"] {
            assert_eq!(split_dependency_list(value), [value], "{value:?}");
        }
        // Siblings: the other macro forms and a bound on
        // either side of the pipe stay whole too, and a
        // following dep still splits off.
        assert_eq!(
            split_dependency_list("foo >= %(echo 1, 2), bar"),
            ["foo >= %(echo 1, 2)", "bar"]
        );
        assert_eq!(split_dependency_list("a >= 1| b, c"), ["a >= 1| b", "c"]);
        assert_eq!(split_dependency_list("a |b >= 1 c"), ["a |b >= 1", "c"]);
        // An escaped percent opens no macro span; an
        // even backslash run leaves the span standing.
        assert_eq!(
            split_dependency_list(r"\%[1, 2], bar"),
            [r"\%[1", "2]", "bar"]
        );
        assert_eq!(
            split_dependency_list(r"\\%[1, 2], bar"),
            [r"\\%[1, 2]", "bar"]
        );
        // Adjacent quoted-closer constructs under the
        // shared budget: the walk stays linear instead
        // of rescanning the quote-bearing suffix per
        // construct.
        let value = "%{?x:\"}\"}".repeat(32_000);
        let started = std::time::Instant::now();
        assert_eq!(split_dependency_list(&value), [value.as_str()]);
        #[cfg(not(debug_assertions))]
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "quoted-closer split took {:?}",
            started.elapsed()
        );
        #[cfg(debug_assertions)]
        let _ = started;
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
            "filesystem(xfs)",
            "language(de)",
            "packageand(a:b)",
            "otherproviders(foo)",
            "pattern:foo",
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
            "packageor(a:b)",
            "packagenot(foo)",
            "packagewith(a:b)",
            "namespace:modalias(pci:v*d*)",
            "pattern:",
            "pattern:foo:bar",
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
    fn macro_atoms_convert_typed() {
        use DependencyTag::*;
        fn macro_bound(name: &str, op: CapabilityOp, evr: &str) -> RichDependency {
            RichDependency::MacroCapability(MacroCapability {
                name: name.to_string(),
                op: Some(op),
                evr: Some(evr.to_string()),
            })
        }
        // Macro name, macro EVR, and each legacy operator
        // convert to the typed bound over the unexpanded
        // atoms; the modern spellings record the same
        // node, so the canonical rendering reparses as
        // the same tree.
        for (tag, text, canonical) in [
            (Provides, "%{name} => %{version}", "%{name} >= %{version}"),
            (Requires, "glibc => %{ver}", "glibc >= %{ver}"),
            (Requires, "%{name} =< 2.0", "%{name} <= 2.0"),
            (Requires, "%{name} >= %{version}", "%{name} >= %{version}"),
            (Requires, "%{name} <= %{version}", "%{name} <= %{version}"),
            (
                Requires,
                "%{name}-devel = %{version}-%{release}",
                "%{name}-devel = %{version}-%{release}",
            ),
            (Requires, "foo => 1.0%{?dist}", "foo >= 1.0%{?dist}"),
            (
                Requires,
                "foo =< %{epoch}:%{version}",
                "foo <= %{epoch}:%{version}",
            ),
            (
                Requires,
                "foo => %{?epoch:%{epoch}:}1.0",
                "foo >= %{?epoch:%{epoch}:}1.0",
            ),
            (Requires, "%name => %version", "%name >= %version"),
            (
                Requires,
                "pkgconfig(%{foo}) => %{ver}",
                "pkgconfig(%{foo}) >= %{ver}",
            ),
            (
                Requires,
                "/usr/%{libdir}/foo => 1",
                "/usr/%{libdir}/foo >= 1",
            ),
            (Requires, "%{bindir}/foo", "%{bindir}/foo"),
            (Requires, "foo => %[%{major} + 1]", "foo >= %[%{major} + 1]"),
            (Requires, "foo => %(echo 1)", "foo >= %(echo 1)"),
            (
                Requires,
                "(%{a} => %{v} or b =< 2)",
                "(%{a} >= %{v} or b <= 2)",
            ),
            (Requires, "foo | %{bar} =< %{v}", "(foo or %{bar} <= %{v})"),
            (Requires, "!%{name}", "(not %{name})"),
            (Provides, "%{expand:/usr/bin/bar}", "%{expand:/usr/bin/bar}"),
            (
                Provides,
                "!%{expand:/usr/bin/bar}",
                "(not %{expand:/usr/bin/bar})",
            ),
            (
                Provides,
                "(not %{expand:/usr/bin/bar})",
                "(not %{expand:/usr/bin/bar})",
            ),
            (Requires, "!foo => %{v}", "(not foo >= %{v})"),
        ] {
            let parsed = RichDependency::parse_tagged(tag, text).expect(text);
            assert_eq!(parsed.to_string(), canonical, "{text:?}");
            assert_eq!(
                RichDependency::parse_tagged(tag, canonical),
                Some(parsed),
                "{text:?}"
            );
        }
        assert_eq!(
            RichDependency::parse_tagged(Provides, "%{name} => %{version}"),
            Some(macro_bound(
                "%{name}",
                CapabilityOp::GreaterEq,
                "%{version}"
            ))
        );
        assert_eq!(
            RichDependency::parse_tagged(Requires, "glibc =< %{ver}"),
            Some(macro_bound("glibc", CapabilityOp::LessEq, "%{ver}"))
        );
        // A plain macro leaf and the standalone parser
        // record the same node; a literal leaf is never a
        // macro leaf and macro text is never a literal
        // capability, path spellings included.
        assert_eq!(
            MacroCapability::parse("%{name} => %{version}"),
            Some(MacroCapability {
                name: "%{name}".to_string(),
                op: Some(CapabilityOp::GreaterEq),
                evr: Some("%{version}".to_string()),
            })
        );
        assert_eq!(MacroCapability::parse("foo >= 1"), None);
        assert_eq!(Capability::parse("%{name} >= %{version}"), None);
        assert_eq!(Capability::parse("/usr/%{libdir}/foo"), None);
        assert!(matches!(
            RichDependency::parse("/usr/%{libdir}/foo"),
            Some(RichDependency::MacroCapability(_))
        ));
        // The walks keep the leaves apart: a macro leaf
        // names no literal capability, and the macro walk
        // names it across branches.
        let parsed = RichDependency::parse("(%{a} => %{v} or b)").expect("walk");
        let literal: Vec<&str> = parsed.capabilities().map(|cap| cap.name.as_str()).collect();
        assert_eq!(literal, ["b"]);
        let macro_names: Vec<&str> = parsed
            .macro_capabilities()
            .map(|cap| cap.name.as_str())
            .collect();
        assert_eq!(macro_names, ["%{a}"]);
        // A dependency list splits macro entries whole and
        // each entry converts through the tag grammar.
        let entries = split_dependency_list("%{name} => %{version}, glibc =< %{ver}");
        assert_eq!(entries, ["%{name} => %{version}", "glibc =< %{ver}"]);
        let rendered: Vec<String> = entries
            .iter()
            .map(|entry| {
                RichDependency::parse_tagged(Requires, entry)
                    .expect(entry)
                    .to_string()
            })
            .collect();
        assert_eq!(rendered, ["%{name} >= %{version}", "glibc <= %{ver}"]);
        // Tag-converting spellings with a macro operand
        // fail closed in the tag that converts them and
        // record as the plain macro leaf elsewhere, as
        // the literal spellings do.
        for (tag, text) in [
            (Supplements, "packageand(%{a}:%{b})"),
            (Provides, "locale(%{foo}:de)"),
            (Conflicts, "otherproviders(%{foo})"),
            (Supplements, "modalias(%{foo})"),
            (Provides, "foo:/usr/%{name}"),
            (Provides, "%{pkg}:/usr/bin/bar"),
            // Negation carries no converting form either,
            // parenthesised or not: parenthesising the
            // spelling cannot smuggle it past the check.
            (Provides, "!(locale(%{foo}:de))"),
            (Provides, "(not locale(%{foo}:de))"),
            (Supplements, "!(packageand(%{a}:%{b}))"),
            (Conflicts, "!(otherproviders(%{foo}))"),
            (Provides, "%{expand:/usr/bin/bar}:/usr/bin/baz"),
            (Provides, "!(%{expand:/usr/bin/bar}:/usr/bin/baz)"),
            (Provides, "!(foo:/usr/%{x})"),
            (Provides, "(not foo:/usr/%{x})"),
        ] {
            assert_eq!(RichDependency::parse_tagged(tag, text), None, "{text:?}");
        }
        for (tag, text) in [
            (Requires, "packageand(%{a}:%{b})"),
            (Requires, "modalias(%{foo})"),
            (Requires, "foo:/usr/%{name}"),
        ] {
            assert!(
                matches!(
                    RichDependency::parse_tagged(tag, text),
                    Some(RichDependency::MacroCapability(_))
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn malformed_macro_atoms_refuse() {
        use DependencyTag::*;
        for text in [
            // A conditional construct alone can expand to
            // nothing, in either atom.
            "%{?with_x:g}",
            "%{?foo:bar} => 1",
            "foo => %{?ver}",
            "%?name => 1",
            // Parameter, unsupported, definition, escaped,
            // and unclosed constructs name no atom.
            "%{1} => 1",
            "%{{name}} => 1",
            "%{define:foo} => 1",
            "%define => 1",
            "foo%%bar => %{v}",
            r"\%{name} => 1",
            "%{name => %{version}",
            "foo => %[%{major} + 1",
            "foo => %(echo 1",
            // A brace argument carrying dependency
            // structure is no atom segment.
            "%{expand:foo bar} => 1",
            "%{?foo:bar >= 1}",
            "x%{?foo:bar|baz} => 1",
            // Glued, dangling, and non-recorded operators
            // refuse over macro atoms as over literal ones.
            "%{name}=>%{version}",
            "%{name} =>",
            "=> %{version}",
            "%{name} != %{v}",
            "foo %{op} 1",
            "%{name} => %{version} extra",
            // Literal segments outside the name/EVR
            // grammar refuse, keyword and invented bases
            // included.
            "and => %{v}",
            "packageor(%{a}) => 1",
            "oth/er => %{v}",
            "foo => %{version}-%{release}-%{extra}",
            "foo => ~%{version}",
            // The depreferred ranking form carries no
            // macro leaf, name or EVR.
            "-%{name}",
            "-foo => %{v}",
        ] {
            assert_eq!(
                RichDependency::parse_tagged(Requires, text),
                None,
                "{text:?}"
            );
        }
        // A hand-built mismatched bound renders both
        // parts, never the bare name with the bound
        // dropped, and the rendering refuses.
        for leaf in [
            MacroCapability {
                name: "%{name}".to_string(),
                op: Some(CapabilityOp::GreaterEq),
                evr: None,
            },
            MacroCapability {
                name: "foo".to_string(),
                op: None,
                evr: Some("%{version}".to_string()),
            },
        ] {
            assert_eq!(MacroCapability::parse(&leaf.to_string()), None);
            assert_ne!(leaf.to_string(), leaf.name);
        }
        assert_eq!(MacroCapability::parse("%{name} =>"), None);
        assert_eq!(MacroCapability::parse("(%{name} => %{version})"), None);
    }

    #[test]
    fn zypp_spellings_are_tag_dependent() {
        use DependencyTag::*;
        // `packageand` converts in Supplements alone, to
        // an `and` over plain names: multi-operand,
        // `pattern:` kept, empties skipped.
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "packageand(a:b:c)"),
            Some(RichDependency::And(vec![cap("a"), cap("b"), cap("c")]))
        );
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "packageand(pattern:foo:bar)"),
            Some(RichDependency::And(vec![cap("pattern:foo"), cap("bar")]))
        );
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "packageand(a::pattern:foo:)"),
            Some(RichDependency::And(vec![cap("a"), cap("pattern:foo")]))
        );
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "packageand(:a:)"),
            Some(cap("a"))
        );
        assert_eq!(
            RichDependency::parse_tagged(
                Supplements,
                "packageand(kernel-default:modalias(pci:v00008086d*))"
            ),
            Some(RichDependency::And(vec![
                cap("kernel-default"),
                RichDependency::Namespace {
                    kind: NamespaceKind::Modalias,
                    value: "pci:v00008086d*".to_string(),
                },
            ]))
        );
        // Elsewhere, and inside a rich dependency, it is
        // the plain recorded name, never converted.
        for tag in [Requires, Provides, Conflicts, Other] {
            assert_eq!(
                RichDependency::parse_tagged(tag, "packageand(a:b)"),
                Some(cap("packageand(a:b)")),
                "{tag:?}"
            );
        }
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "(packageand(a:b) or c)"),
            Some(RichDependency::Or(vec![cap("packageand(a:b)"), cap("c")]))
        );
        // Namespace spellings in Supplements, recursing
        // inside rich dependencies in any tag.
        for (text, kind, value) in [
            ("modalias(pci:v*d*)", NamespaceKind::Modalias, "pci:v*d*"),
            ("language(de)", NamespaceKind::Language, "de"),
            ("filesystem(xfs)", NamespaceKind::Filesystem, "xfs"),
        ] {
            let node = RichDependency::Namespace {
                kind,
                value: value.to_string(),
            };
            assert_eq!(
                RichDependency::parse_tagged(Supplements, text),
                Some(node.clone()),
                "{text}"
            );
            assert_eq!(
                RichDependency::parse(&format!("({text} and foo)")),
                Some(RichDependency::And(vec![node, cap("foo")])),
                "{text}"
            );
            // A bare namespace spelling outside Supplements
            // is the plain recorded name.
            assert_eq!(
                RichDependency::parse_tagged(Requires, text),
                Some(cap(text)),
                "{text}"
            );
        }
        let parsed =
            RichDependency::parse_tagged(Supplements, "modalias(pci:v*d*)").expect("namespace");
        assert_eq!(parsed.to_string(), "namespace:modalias(pci:v*d*)");
        assert_eq!(
            RichDependency::parse_tagged(Supplements, &parsed.to_string()),
            Some(parsed)
        );
        // `otherproviders` converts in Conflicts alone.
        let parsed =
            RichDependency::parse_tagged(Conflicts, "otherproviders(foo-branding)").expect("node");
        assert_eq!(
            parsed,
            RichDependency::OtherProviders(Box::new(Capability {
                name: "foo-branding".to_string(),
                op: None,
                evr: None,
            }))
        );
        assert_eq!(parsed.to_string(), "otherproviders(foo-branding)");
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "otherproviders(foo)"),
            Some(cap("otherproviders(foo)"))
        );
        // `locale` and split-provides in Provides, with
        // the supplement each generates.
        let parsed = RichDependency::parse_tagged(Provides, "locale(foo:de;fr)").expect("locale");
        assert_eq!(parsed.to_string(), "locale(foo:de;fr)");
        assert_eq!(
            parsed.generated_supplement(),
            Some(RichDependency::And(vec![
                cap("foo"),
                RichDependency::Or(vec![
                    RichDependency::Namespace {
                        kind: NamespaceKind::Language,
                        value: "de".to_string(),
                    },
                    RichDependency::Namespace {
                        kind: NamespaceKind::Language,
                        value: "fr".to_string(),
                    },
                ]),
            ]))
        );
        let parsed = RichDependency::parse_tagged(Provides, "locale(de)").expect("locale");
        assert_eq!(
            parsed.generated_supplement(),
            Some(RichDependency::Namespace {
                kind: NamespaceKind::Language,
                value: "de".to_string(),
            })
        );
        let parsed =
            RichDependency::parse_tagged(Provides, "foo:/usr/bin/bar").expect("splitprovides");
        assert_eq!(parsed.to_string(), "foo:/usr/bin/bar");
        assert_eq!(
            parsed.generated_supplement(),
            Some(RichDependency::Namespace {
                kind: NamespaceKind::SplitProvides,
                value: "foo:/usr/bin/bar".to_string(),
            })
        );
        assert_eq!(
            RichDependency::parse_tagged(Requires, "foo:/usr/bin/bar"),
            Some(cap("foo:/usr/bin/bar"))
        );
        // The walk names operands, the symbol, and the
        // locale/split packages.
        let parsed = RichDependency::parse_tagged(Supplements, "packageand(a:b)").expect("walk");
        let names: Vec<&str> = parsed.capabilities().map(|cap| cap.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        // Negation shares the rich conversion, and the
        // solver `namespace:` forms read back.
        assert_eq!(
            RichDependency::parse("!modalias(pci:v*d*)"),
            RichDependency::parse("(not modalias(pci:v*d*))")
        );
        assert_eq!(RichDependency::parse("!modalias(pci:v*d*) >= 1"), None);
        let generated = RichDependency::parse_tagged(Provides, "foo:/usr/bin/bar")
            .expect("split")
            .generated_supplement()
            .expect("supplement");
        assert_eq!(
            RichDependency::parse_tagged(Supplements, &generated.to_string()),
            Some(generated)
        );
        assert_eq!(
            RichDependency::parse_tagged(Conflicts, "namespace:otherproviders(foo)"),
            RichDependency::parse_tagged(Conflicts, "otherproviders(foo)")
        );
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "modalias(of:N*T*Cqcom,msm8996*)")
                .map(|node| node.to_string()),
            Some("namespace:modalias(of:N*T*Cqcom,msm8996*)".to_string())
        );
        assert_eq!(DependencyTag::from_name("BuildConflicts"), Other);
        // Plain base names attempt no spelling.
        assert_eq!(
            RichDependency::parse("-filesystem"),
            Some(RichDependency::Depreferred(Box::new(Capability {
                name: "filesystem".to_string(),
                op: None,
                evr: None
            })))
        );
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "packageand(filesystem:bar)"),
            Some(RichDependency::And(vec![cap("filesystem"), cap("bar")]))
        );
        assert_eq!(
            RichDependency::parse_tagged(Supplements, "packageand(foo:namespace)"),
            Some(RichDependency::And(vec![cap("foo"), cap("namespace")]))
        );
        assert_eq!(
            RichDependency::parse_tagged(
                Supplements,
                "packageand(namespace:modalias(pci:v*d*):bar)"
            )
            .map(|node| node.to_string()),
            Some("(namespace:modalias(pci:v*d*) and bar)".to_string())
        );
        assert!(
            RichDependency::parse_tagged(
                Supplements,
                "modalias(of:NethernetT(null)Cfsl,imx6q-fec)"
            )
            .is_some()
        );
        // Invented siblings and malformed spellings fail
        // closed in the tag that would convert them.
        for (tag, text) in [
            (Supplements, "packageor(a:b)"),
            (Supplements, "packagenot(a)"),
            (Supplements, "packagewith(a:b)"),
            (Requires, "packageor(a:b)"),
            (Supplements, "packageand()"),
            (Supplements, "packageand(::)"),
            (Supplements, "packageand(pattern:)"),
            (Supplements, "packageand(a:b) >= 1"),
            (Supplements, "modalias()"),
            (Supplements, "language()"),
            (Supplements, "filesystem()"),
            (Conflicts, "otherproviders()"),
            (Conflicts, "otherproviders(a:b)"),
            (Provides, "locale()"),
            (Provides, "locale(foo:)"),
            (Provides, "locale(foo:de;)"),
            (Provides, "foo:/usr/bin/bar("),
            (Supplements, "-modalias(pci:v*d*)"),
            (Supplements, "-packageand(a:b)"),
            (Conflicts, "-otherproviders(foo)"),
            (Supplements, "packageand(language(123):bar)"),
            (Supplements, "packageand(modalias():bar)"),
            (Supplements, "!packageand(a:b)"),
            (Conflicts, "!otherproviders(foo) >= 1"),
            (Provides, "!locale(foo:de)"),
            (Provides, "!foo:/usr/bin/bar"),
            (Supplements, "-language(123)"),
            (Supplements, "(-packageand(a:b) or x)"),
            (Supplements, "(!packageand(a:b) >= 1 or x)"),
            (Supplements, "(not packageand(a:b))"),
            (Conflicts, "x | !otherproviders(foo) >= 1"),
            (Provides, "(not locale(foo:de))"),
            (Provides, "(not foo:/usr/bin/bar)"),
            (Supplements, "(not (packageand(a:b)))"),
            (Supplements, "!(packageand(a:b))"),
            (Supplements, "(not ((packageand(a:b))))"),
            (Conflicts, "(not (otherproviders(foo)))"),
            (Conflicts, "!(otherproviders(foo))"),
            (Provides, "(not (locale(foo:de)))"),
            (Provides, "!(locale(foo:de))"),
            (Provides, "(not (foo:/usr/bin/bar))"),
            (Provides, "!(foo:/usr/bin/bar)"),
        ] {
            assert_eq!(
                RichDependency::parse_tagged(tag, text),
                None,
                "{tag:?} {text:?}"
            );
        }
        // Tag names read case-insensitively, qualifier aside.
        assert_eq!(DependencyTag::from_name("Supplements"), Supplements);
        assert_eq!(DependencyTag::from_name("requires(post)"), Requires);
        assert_eq!(DependencyTag::from_name("BuildRequires"), BuildRequires);
        assert_eq!(DependencyTag::from_name("BuildPreReq"), BuildRequires);
        assert_eq!(DependencyTag::from_name("PreReq"), Requires);
        assert_eq!(DependencyTag::from_name("Summary"), Other);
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
