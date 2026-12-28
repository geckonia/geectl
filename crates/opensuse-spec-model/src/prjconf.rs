//! The literal prjconf (project configuration / buildconfig)
//! grammar: line kinds, conditional recognition, macro
//! definitions, macro expansion and `%if` condition
//! evaluation.
//!
//! Model only, no policy: which directives a consumer
//! recognises, what a dead or unevaluatable branch means,
//! solver state, findings, rendering and error mapping stay
//! in the consumer (geectl's OBS validation, buildcrab's
//! solver hints). What is shared is the grammar both judge
//! by, pinned against the OBS server sources: the grammar is
//! `Build::read_config` / `Build::Rpm::parse` (obs-build
//! `Build.pm`, master `0f76cc9`) — `%if` / `%ifarch` /
//! `%ifnarch` / `%ifos` / `%ifnos` and `%elif` / `%elifarch`
//! / `%elifos` are the conditionals, exact-case lowercase;
//! `%elifnarch` / `%elifnos` are not conditionals and the
//! server ignores those lines; `Macros:` sections are
//! verbatim blobs; the standard macros (`ix86`, `x86_64`,
//! `arm`, `mips`, `sparc`, `alpha`, `power64`, `riscv`,
//! `loongarch64`, `nil`) plus `_target_cpu` and
//! `_target_os` (`linux`) are seeded before parsing.
//!
//! Evaluation is bounded and fail-closed: macro expansion
//! has a depth cap, a length cap, a per-evaluation step
//! budget and a per-evaluation expanded-byte budget, and
//! `%if` expressions have a nesting and token cap. Past any
//! cap, and for any form the grammar does not model, the
//! result is [`Unevaluatable`] — never guessed. What a
//! consumer does with that (poison a list, refuse the parse)
//! is its policy.
//!
//! # Example
//!
//! ```
//! use opensuse_spec_model::prjconf::{
//!     classify_line, ConditionalKind, PrjconfLine, PrjconfMacros,
//! };
//!
//! let mut macros = PrjconfMacros::with_std_macros("x86_64");
//! macros.define("_project", "openSUSE:Factory");
//! assert!(matches!(
//!     classify_line("%ifarch x86_64"),
//!     PrjconfLine::Conditional {
//!         kind: ConditionalKind::IfArch,
//!         argument: "x86_64",
//!     }
//! ));
//! assert_eq!(
//!     macros.eval_conditional(
//!         ConditionalKind::If,
//!         "\"%_project\" == \"openSUSE:Factory\"",
//!         "x86_64",
//!     ),
//!     Ok(true)
//! );
//! ```

use std::collections::HashMap;
use std::collections::HashSet;

use crate::spec::is_rpm_whitespace;

/// A conditional directive kind: the exact set
/// `Build::Rpm::parse` recognises, exact-case lowercase.
/// `%elifnarch` / `%elifnos` are absent on purpose — they
/// classify as [`PrjconfLine::IgnoredConditional`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConditionalKind {
    If,
    IfArch,
    IfNArch,
    IfOs,
    IfNoOs,
    Elif,
    ElifArch,
    ElifOs,
    Else,
    Endif,
}

impl ConditionalKind {
    /// The directive name without the `%`.
    pub fn name(self) -> &'static str {
        match self {
            ConditionalKind::If => "if",
            ConditionalKind::IfArch => "ifarch",
            ConditionalKind::IfNArch => "ifnarch",
            ConditionalKind::IfOs => "ifos",
            ConditionalKind::IfNoOs => "ifnos",
            ConditionalKind::Elif => "elif",
            ConditionalKind::ElifArch => "elifarch",
            ConditionalKind::ElifOs => "elifos",
            ConditionalKind::Else => "else",
            ConditionalKind::Endif => "endif",
        }
    }
}

/// One prjconf line, classified by literal shape only.
/// Whether a directive name is recognised, whether a glued
/// `Name:value` form is accepted, and what an argument may
/// contain are consumer policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrjconfLine<'a> {
    Blank,
    Comment,
    Conditional {
        kind: ConditionalKind,
        argument: &'a str,
    },
    /// `%elifnarch` / `%elifnos`: not conditionals in
    /// `Build::Rpm::parse`; the server ignores the line.
    IgnoredConditional {
        name: &'a str,
        argument: &'a str,
    },
    /// `Macros:` (case-insensitive), opening a verbatim
    /// macro section.
    MacrosStart,
    /// `:Macros` (case-insensitive), closing one.
    MacrosEnd,
    /// Any other `%` line: `%define name value`, `%undef
    /// name`, a bare `%name` reference, `%{...}`. The word
    /// is the first whitespace-separated word after the `%`.
    PercentLine {
        word: &'a str,
        argument: &'a str,
    },
    /// A `Name: value` line with an alphabetic name. The
    /// value is trimmed of surrounding rpm whitespace.
    Directive {
        name: &'a str,
        value: &'a str,
    },
    /// Anything else, trimmed.
    Other(&'a str),
}

/// Classify one prjconf line by literal shape. Leading and
/// trailing rpm whitespace is not part of any kind. A
/// conditional name must be followed by rpm whitespace or
/// end of line: `%if(x)` is a percent line, not a
/// conditional, and a glued non-ASCII separator does not
/// invent a branch.
pub fn classify_line(line: &str) -> PrjconfLine<'_> {
    let trimmed = line.trim_matches(is_rpm_whitespace);
    if trimmed.is_empty() {
        return PrjconfLine::Blank;
    }
    if trimmed.starts_with('#') {
        return PrjconfLine::Comment;
    }
    if trimmed.eq_ignore_ascii_case("macros:") {
        return PrjconfLine::MacrosStart;
    }
    if trimmed.eq_ignore_ascii_case(":macros") {
        return PrjconfLine::MacrosEnd;
    }
    if let Some(rest) = trimmed.strip_prefix('%') {
        let name_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let (name, after) = rest.split_at(name_len);
        if !name.is_empty() && (after.is_empty() || after.starts_with(is_rpm_whitespace)) {
            let argument = after.trim_matches(is_rpm_whitespace);
            let kind = match name {
                "if" => Some(ConditionalKind::If),
                "ifarch" => Some(ConditionalKind::IfArch),
                "ifnarch" => Some(ConditionalKind::IfNArch),
                "ifos" => Some(ConditionalKind::IfOs),
                "ifnos" => Some(ConditionalKind::IfNoOs),
                "elif" => Some(ConditionalKind::Elif),
                "elifarch" => Some(ConditionalKind::ElifArch),
                "elifos" => Some(ConditionalKind::ElifOs),
                "else" => Some(ConditionalKind::Else),
                "endif" => Some(ConditionalKind::Endif),
                _ => None,
            };
            if let Some(kind) = kind {
                return PrjconfLine::Conditional { kind, argument };
            }
            if matches!(name, "elifnarch" | "elifnos") {
                return PrjconfLine::IgnoredConditional { name, argument };
            }
            return PrjconfLine::PercentLine {
                word: name,
                argument,
            };
        }
        let (word, argument) = split_first_word(rest);
        return PrjconfLine::PercentLine { word, argument };
    }
    if let Some((name, value)) = trimmed.split_once(':')
        && !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphabetic())
    {
        return PrjconfLine::Directive {
            name,
            value: value.trim_matches(is_rpm_whitespace),
        };
    }
    PrjconfLine::Other(trimmed)
}

/// Split a string into its first rpm-whitespace-separated
/// word and the rest after it (leading rpm whitespace
/// trimmed). A non-ASCII space separates nothing, matching
/// the conditional boundary in [`classify_line`].
fn split_first_word(s: &str) -> (&str, &str) {
    let s = s.trim_start_matches(is_rpm_whitespace);
    match s.find(is_rpm_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim_start_matches(is_rpm_whitespace)),
        None => (s, ""),
    }
}

/// A macro definition read off one line: `%define name
/// value`, `%global name value`, or `%name value`. Applying
/// it — defining, or marking unknown inside a branch whose
/// state is uncertain — is consumer policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroDefinition<'a> {
    /// The defined name; for a parameterised definition the
    /// base name before the `(`.
    pub name: &'a str,
    pub value: &'a str,
    /// `%define name(args) value`: the value depends on the
    /// call site, so any use is unevaluatable.
    pub parameterised: bool,
}

/// Read a macro definition line, when the line is one.
/// Exact-case lowercase `%define` / `%global`, like the
/// server: `%DEFINE` does not define a macro (it reads as
/// a definition of a macro named `DEFINE`, which no
/// conditional will ever reference as intended — consumers
/// dispatch on the percent word first when that matters).
pub fn parse_macro_definition(line: &str) -> Option<MacroDefinition<'_>> {
    let rest = line
        .trim_start_matches(is_rpm_whitespace)
        .strip_prefix('%')?;
    let (word, after) = split_first_word(rest);
    let (name, value) = if word == "define" || word == "global" {
        split_first_word(after)
    } else {
        (word, after)
    };
    if name.is_empty() {
        return None;
    }
    let parameterised = name.contains('(');
    let name = name.split('(').next().unwrap_or(name);
    if name.is_empty() {
        return None;
    }
    Some(MacroDefinition {
        name,
        value,
        parameterised,
    })
}

/// A macro table: defined names with their raw values, plus names
/// whose value cannot be known (defined inside a branch the evaluator
/// could not resolve, or parameterised). Any use of an unknown name
/// makes the expansion unevaluatable.
#[derive(Debug, Clone, Default)]
pub struct PrjconfMacros {
    defs: HashMap<String, String>,
    unknown: HashSet<String>,
    /// Macro references expanded so far in this evaluation. A table
    /// is created per evaluation, so the budget is per evaluation:
    /// it bounds the total expansion work even when every expansion
    /// is empty and the length cap never trips.
    steps: std::cell::Cell<u64>,
    /// Bytes of expanded output produced so far in this evaluation.
    /// The length cap bounds one `expand_macros` result, but a line
    /// fanning one large value out thousands of times stores a fresh
    /// copy per reference, so the per-call cap never trips while
    /// memory grows without bound; this budget bounds the total.
    expanded_bytes: std::cell::Cell<usize>,
}

impl PrjconfMacros {
    /// An empty table: no standard macros seeded.
    pub fn new() -> Self {
        PrjconfMacros::default()
    }

    /// Define `name` with a raw (unexpanded) value, clearing
    /// any unknown marking.
    pub fn define(&mut self, name: &str, value: &str) {
        self.defs.insert(name.to_string(), value.to_string());
        self.unknown.remove(name);
    }

    /// Mark `name` defined-but-unknowable: any use makes the
    /// expansion unevaluatable, and definedness checks
    /// (`%{?name}`) refuse instead of reading it as absent.
    pub fn mark_unknown(&mut self, name: &str) {
        self.defs.remove(name);
        self.unknown.insert(name.to_string());
    }

    /// Forget `name` entirely: neither defined nor unknown
    /// (`%undef` in a certain branch).
    pub fn forget(&mut self, name: &str) {
        self.defs.remove(name);
        self.unknown.remove(name);
    }

    /// The raw value of `name`, when defined with one.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.defs.get(name).map(String::as_str)
    }

    /// Whether `name` is marked defined-but-unknowable.
    pub fn is_unknown(&self, name: &str) -> bool {
        self.unknown.contains(name)
    }

    /// Reset the per-evaluation expansion budgets, for a
    /// caller reusing one table across independent
    /// evaluations.
    pub fn reset_budgets(&self) {
        self.steps.set(0);
        self.expanded_bytes.set(0);
    }

    /// Expand macros in `text` against this table. Supports
    /// `%%`, `%name`, `%{name}`, `%{?name}`,
    /// `%{?name:expr}`, `%{!?name:expr}` / `%{?!name:expr}`, `%{name:-default}`
    /// and `%{sub %name start length}` (the 1-based
    /// substring form prjconf conditions carry). Anything
    /// else with a `%` is unevaluatable.
    pub fn expand(&self, text: &str) -> Result<String, Unevaluatable> {
        expand_macros(text, self, 0)
    }

    /// Evaluate a `%if` expression against this table:
    /// macro expansion first, then the expression grammar.
    /// Numbers compare numerically; strings compare by
    /// equality only (a relational comparison of non-numeric
    /// strings is unevaluatable).
    pub fn eval_condition(&self, expr: &str) -> Result<bool, Unevaluatable> {
        eval_condition(expr, self)
    }

    /// Evaluate one conditional directive's argument.
    /// `%ifarch` / `%ifnarch` match `arch` against the
    /// macro-expanded list; `%ifos` / `%ifnos` match
    /// `_target_os` the same way: its value is expanded
    /// before matching, an unknown `_target_os` is
    /// unevaluatable, and only an absent one defaults to
    /// `linux`.
    /// An empty argument is [`ConditionError::MissingArgument`]
    /// for every form that takes one — an arch-blind or
    /// expression-less branch is never silently selected.
    /// `%else` / `%endif` carry no condition and refuse as
    /// unevaluatable; whether their argument must be empty
    /// is consumer policy.
    pub fn eval_conditional(
        &self,
        kind: ConditionalKind,
        argument: &str,
        arch: &str,
    ) -> Result<bool, ConditionError> {
        match kind {
            ConditionalKind::If | ConditionalKind::Elif => {
                if argument.trim_matches(is_rpm_whitespace).is_empty() {
                    return Err(ConditionError::MissingArgument);
                }
                self.eval_condition(argument)
                    .map_err(ConditionError::Unevaluatable)
            }
            ConditionalKind::IfArch | ConditionalKind::ElifArch | ConditionalKind::IfNArch => {
                if argument.trim_matches(is_rpm_whitespace).is_empty() {
                    return Err(ConditionError::MissingArgument);
                }
                let expanded = self
                    .expand(argument)
                    .map_err(ConditionError::Unevaluatable)?;
                let listed = expanded.split_whitespace().any(|a| a == arch);
                Ok(if kind == ConditionalKind::IfNArch {
                    !listed
                } else {
                    listed
                })
            }
            ConditionalKind::IfOs | ConditionalKind::ElifOs | ConditionalKind::IfNoOs => {
                if argument.trim_matches(is_rpm_whitespace).is_empty() {
                    return Err(ConditionError::MissingArgument);
                }
                let expanded = self
                    .expand(argument)
                    .map_err(ConditionError::Unevaluatable)?;
                let os = if self.is_unknown("_target_os") {
                    return Err(ConditionError::Unevaluatable(Unevaluatable));
                } else if self.get("_target_os").is_some() {
                    self.expand("%{_target_os}")
                        .map_err(ConditionError::Unevaluatable)?
                } else {
                    "linux".to_string()
                };
                let listed = expanded.split_whitespace().any(|o| o == os);
                Ok(if kind == ConditionalKind::IfNoOs {
                    !listed
                } else {
                    listed
                })
            }
            ConditionalKind::Else | ConditionalKind::Endif => {
                Err(ConditionError::Unevaluatable(Unevaluatable))
            }
        }
    }

    /// Charge one step of expansion work; the budget is exhausted
    /// past `MAX_EVAL_STEPS`, and the expansion is unevaluatable.
    fn tick(&self) -> Result<(), Unevaluatable> {
        let steps = self.steps.get() + 1;
        self.steps.set(steps);
        if steps > MAX_EVAL_STEPS {
            return Err(Unevaluatable);
        }
        Ok(())
    }

    /// Charge `bytes` of expanded output to this evaluation; past
    /// `MAX_EVAL_EXPANDED_BYTES` the expansion is unevaluatable.
    fn charge(&self, bytes: usize) -> Result<(), Unevaluatable> {
        let total = self.expanded_bytes.get().saturating_add(bytes);
        self.expanded_bytes.set(total);
        if total > MAX_EVAL_EXPANDED_BYTES {
            return Err(Unevaluatable);
        }
        Ok(())
    }
}

/// The macro expansion failed because a referenced name is undefined,
/// unknown, or uses a form the evaluator does not model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unevaluatable;

// The largest expansion `expand_macros` returns: macro values
// multiply at every level, so the depth cap alone does not bound
// memory. Anything larger is unevaluatable, never guessed.
const MAX_EXPANDED_LEN: usize = 1 << 20;

// The most macro references one evaluation expands: the length cap
// does not bound work when macros expand to `""` (an empty
// expansion fans out without growing anything), so the call budget
// does. A real config expands orders of magnitude fewer references;
// a fan-out like `%a16` over twenty empty `%a0` references each
// trips it. Past the budget the expansion is unevaluatable.
const MAX_EVAL_STEPS: u64 = 1_000_000;

// The most bytes of expanded output one evaluation produces in
// total: the length cap bounds one `expand_macros` result, but a
// line fanning one large value out thousands of times stores a
// fresh copy per reference, so the per-call cap never trips while
// memory grows without bound (a 1 MiB value referenced 2000 times
// on one 6 KB line stores ~4 GB). A real config expands orders of
// magnitude less; past the budget the expansion is unevaluatable.
const MAX_EVAL_EXPANDED_BYTES: usize = 8 << 20;

// The deepest `%if` expression nesting (`(` or `!`): each level
// recurses, so an unbounded expression aborts the process on stack
// overflow instead of returning a mapped error. Past the depth the
// condition is unevaluatable.
const MAX_EXPR_DEPTH: usize = 64;

// The most tokens one `%if` expression holds: bounds the parser's
// work linearly in the expanded text.
const MAX_EXPR_TOKENS: usize = 4096;

impl std::fmt::Display for Unevaluatable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unevaluatable prjconf condition or macro expansion")
    }
}

impl std::error::Error for Unevaluatable {}

/// Why a conditional directive's argument did not evaluate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionError {
    /// The directive takes an argument and none was given.
    MissingArgument,
    /// The argument uses a form the grammar does not model,
    /// references an undefined or unknown macro, or exceeds
    /// an evaluation bound.
    Unevaluatable(Unevaluatable),
}

impl std::fmt::Display for ConditionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConditionError::MissingArgument => f.write_str("prjconf conditional needs an argument"),
            ConditionError::Unevaluatable(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ConditionError {}

fn expand_macros(
    text: &str,
    macros: &PrjconfMacros,
    depth: usize,
) -> Result<String, Unevaluatable> {
    if depth > 16 {
        return Err(Unevaluatable);
    }
    if text.len() > MAX_EXPANDED_LEN {
        return Err(Unevaluatable);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pct) = rest.find('%') {
        if out.len() > MAX_EXPANDED_LEN {
            return Err(Unevaluatable);
        }
        macros.charge(pct)?;
        out.push_str(&rest[..pct]);
        rest = &rest[pct..];
        if let Some(tail) = rest.strip_prefix("%%") {
            macros.charge(1)?;
            out.push('%');
            rest = tail;
            continue;
        }
        if let Some(tail) = rest.strip_prefix("%{") {
            let Some(close) = find_brace_close(tail) else {
                return Err(Unevaluatable);
            };
            let inner = &tail[..close];
            let after = &tail[close + 1..];
            macros.tick()?;
            let expanded = expand_braced(inner, macros, depth)?;
            macros.charge(expanded.len())?;
            out.push_str(&expanded);
            rest = after;
            continue;
        }
        let name: String = rest[1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            return Err(Unevaluatable);
        }
        if macros.unknown.contains(&name) || !macros.defs.contains_key(&name) {
            return Err(Unevaluatable);
        }
        macros.tick()?;
        let expanded = expand_macros(&macros.defs[&name], macros, depth + 1)?;
        macros.charge(expanded.len())?;
        out.push_str(&expanded);
        rest = &rest[1 + name.len()..];
    }
    macros.charge(rest.len())?;
    out.push_str(rest);
    if out.len() > MAX_EXPANDED_LEN {
        return Err(Unevaluatable);
    }
    Ok(out)
}

/// The index of the `}` closing the `%{` whose body starts
/// at `tail`, counting nested braces. The one brace-matching
/// rule expansion and reference scanning share.
pub fn find_brace_close(tail: &str) -> Option<usize> {
    let mut depth = 0;
    for (i, c) in tail.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

/// Expand one `%{...}` body.
fn expand_braced(
    inner: &str,
    macros: &PrjconfMacros,
    depth: usize,
) -> Result<String, Unevaluatable> {
    if let Some(body) = inner
        .strip_prefix("!?")
        .or_else(|| inner.strip_prefix("?!"))
    {
        let Some((name, expr)) = split_colon_expr(body) else {
            return Err(Unevaluatable);
        };
        if macros.unknown.contains(&name) {
            return Err(Unevaluatable);
        }
        if !macros.defs.contains_key(&name) {
            return match expr {
                Some(expr) => expand_macros(expr, macros, depth + 1),
                // The bare negated form is empty either way.
                None => Ok(String::new()),
            };
        }
        return Ok(String::new());
    }
    if let Some(body) = inner.strip_prefix('?') {
        let Some((name, expr)) = split_colon_expr(body) else {
            return Err(Unevaluatable);
        };
        if macros.unknown.contains(&name) {
            return Err(Unevaluatable);
        }
        if macros.defs.contains_key(&name) {
            return match expr {
                Some(expr) => expand_macros(expr, macros, depth + 1),
                None => expand_macros(&macros.defs[&name], macros, depth + 1),
            };
        }
        return Ok(String::new());
    }
    if let Some(rest) = inner.strip_prefix("sub ") {
        // `%{sub %name start length}`: the 1-based substring
        // form prjconf conditions carry (a project-name
        // prefix comparison). Exactly that shape; anything
        // else is unevaluatable.
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let [name, start, len] = fields.as_slice() else {
            return Err(Unevaluatable);
        };
        let Some(name) = name.strip_prefix('%') else {
            return Err(Unevaluatable);
        };
        let (Ok(start), Ok(len)) = (start.parse::<usize>(), len.parse::<usize>()) else {
            return Err(Unevaluatable);
        };
        if start == 0 || macros.unknown.contains(name) {
            return Err(Unevaluatable);
        }
        let Some(value) = macros.defs.get(name) else {
            return Err(Unevaluatable);
        };
        let value = expand_macros(value, macros, depth + 1)?;
        return Ok(value.chars().skip(start - 1).take(len).collect());
    }
    let name_len = inner
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .map(char::len_utf8)
        .sum::<usize>();
    let name = &inner[..name_len];
    let rest = &inner[name_len..];
    if let Some(default) = rest.strip_prefix(":-") {
        if name.is_empty() {
            return Err(Unevaluatable);
        }
        if macros.unknown.contains(name) {
            return Err(Unevaluatable);
        }
        if let Some(value) = macros.defs.get(name) {
            let expanded = expand_macros(value, macros, depth + 1)?;
            if !expanded.is_empty() {
                return Ok(expanded);
            }
        }
        return expand_macros(default, macros, depth + 1);
    }
    if !rest.is_empty() {
        return Err(Unevaluatable);
    }
    if macros.unknown.contains(name) || !macros.defs.contains_key(name) {
        return Err(Unevaluatable);
    }
    expand_macros(&macros.defs[name], macros, depth + 1)
}

/// Split a `%{?name...}` / `%{!?name...}` / `%{?!name...}` body into the name and the
/// optional `:expr` after it.
fn split_colon_expr(body: &str) -> Option<(String, Option<&str>)> {
    let name: String = body
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    let rest = &body[name.len()..];
    match rest.strip_prefix(':') {
        // An empty conditional value is the bare form.
        Some("") => Some((name, None)),
        Some(expr) => Some((name, Some(expr))),
        None if rest.is_empty() => Some((name, None)),
        // A malformed tail is unevaluatable, never a
        // definite bare conditional.
        None => None,
    }
}

/// A value in a `%if` expression.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExprValue {
    Int(i64),
    Str(String),
}

impl ExprValue {
    /// `Build::Rpm::expr_boolify`: a number is true when non-zero;
    /// a string is true when non-empty — including `"0"`, which the
    /// server treats as true. Only an unquoted `0` (an `Int`) is
    /// false.
    fn truthy(&self) -> bool {
        match self {
            ExprValue::Int(n) => *n != 0,
            ExprValue::Str(s) => !s.is_empty(),
        }
    }
}

/// Evaluate a `%if` condition after macro expansion; see
/// [`PrjconfMacros::eval_condition`].
fn eval_condition(expr: &str, macros: &PrjconfMacros) -> Result<bool, Unevaluatable> {
    let expanded = expand_macros(expr, macros, 0)?;
    let tokens = tokenize_expr(&expanded)?;
    let mut parser = ExprParser {
        tokens: &tokens,
        pos: 0,
    };
    let value = parser.parse_or(0)?;
    if parser.pos != tokens.len() {
        return Err(Unevaluatable);
    }
    Ok(value.truthy())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExprToken {
    Int(i64),
    Str(String),
    Op(&'static str),
    LParen,
    RParen,
}

/// Tokenize an expanded `%if` expression. A `%` left over after
/// expansion is unevaluatable. So is non-canonical input the server's
/// `expr` rejects: a `-` before a non-digit, and a bare word starting
/// with a digit that is not a plain integer (`15.6`). Anything the
/// tokenizer cannot model is unevaluatable, never guessed.
fn tokenize_expr(expr: &str) -> Result<Vec<ExprToken>, Unevaluatable> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if tokens.len() > MAX_EXPR_TOKENS {
            return Err(Unevaluatable);
        }
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '(' {
            tokens.push(ExprToken::LParen);
            i += 1;
            continue;
        }
        if c == ')' {
            tokens.push(ExprToken::RParen);
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            let quote = c;
            let mut s = String::new();
            i += 1;
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    s.push(chars[i]);
                } else {
                    s.push(chars[i]);
                }
                i += 1;
            }
            if i >= chars.len() {
                return Err(Unevaluatable);
            }
            i += 1;
            tokens.push(ExprToken::Str(s));
            continue;
        }
        if c == '%' {
            return Err(Unevaluatable);
        }
        if c == '&' || c == '|' {
            let op = if c == '&' { "&&" } else { "||" };
            if i + 1 >= chars.len() || chars[i + 1] != c {
                return Err(Unevaluatable);
            }
            tokens.push(ExprToken::Op(op));
            i += 2;
            continue;
        }
        if c == '=' || c == '!' || c == '<' || c == '>' {
            if i + 1 < chars.len() && chars[i + 1] == '=' {
                let op = match c {
                    '=' => "==",
                    '!' => "!=",
                    '<' => "<=",
                    '>' => ">=",
                    _ => unreachable!(),
                };
                tokens.push(ExprToken::Op(op));
                i += 2;
            } else if c == '<' || c == '>' {
                tokens.push(ExprToken::Op(if c == '<' { "<" } else { ">" }));
                i += 1;
            } else if c == '!' {
                tokens.push(ExprToken::Op("!"));
                i += 1;
            } else {
                return Err(Unevaluatable);
            }
            continue;
        }
        if c == '-' && (i + 1 >= chars.len() || !chars[i + 1].is_ascii_digit()) {
            // A `-` before a non-digit is neither an operator here
            // nor a number: the server's `expr` rejects it.
            return Err(Unevaluatable);
        }
        if c.is_ascii_digit() || c == '-' {
            let start = i;
            if chars[i] == '-' {
                i += 1;
            }
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let num: String = chars[start..i].iter().collect();
            // A number followed immediately by a word character is
            // not a number (e.g. `15.6`): the server's `expr`
            // rejects the bare word, so it is unevaluatable.
            if i < chars.len()
                && (chars[i] == '.' || chars[i].is_ascii_alphanumeric() || chars[i] == '_')
            {
                return Err(Unevaluatable);
            }
            let n: i64 = num.parse().map_err(|_| Unevaluatable)?;
            tokens.push(ExprToken::Int(n));
            continue;
        }
        let mut word = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(
                chars[i],
                '(' | ')' | '&' | '|' | '=' | '!' | '<' | '>' | '\'' | '"'
            )
        {
            word.push(chars[i]);
            i += 1;
        }
        if word.is_empty() {
            return Err(Unevaluatable);
        }
        match word.parse::<i64>() {
            Ok(n) => tokens.push(ExprToken::Int(n)),
            Err(_) => tokens.push(ExprToken::Str(word)),
        }
    }
    Ok(tokens)
}

struct ExprParser<'a> {
    tokens: &'a [ExprToken],
    pos: usize,
}

impl ExprParser<'_> {
    fn peek(&self) -> Option<&ExprToken> {
        self.tokens.get(self.pos)
    }

    fn eat_op(&mut self, op: &'static str) -> bool {
        if self.peek() == Some(&ExprToken::Op(op)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self, depth: usize) -> Result<ExprValue, Unevaluatable> {
        let mut left = self.parse_and(depth)?;
        while self.eat_op("||") {
            let right = self.parse_and(depth)?;
            left = ExprValue::Int(i64::from(left.truthy() || right.truthy()));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<ExprValue, Unevaluatable> {
        let mut left = self.parse_equality(depth)?;
        while self.eat_op("&&") {
            let right = self.parse_equality(depth)?;
            left = ExprValue::Int(i64::from(left.truthy() && right.truthy()));
        }
        Ok(left)
    }

    fn parse_equality(&mut self, depth: usize) -> Result<ExprValue, Unevaluatable> {
        let mut left = self.parse_relational(depth)?;
        loop {
            if self.eat_op("==") {
                let right = self.parse_relational(depth)?;
                left = ExprValue::Int(i64::from(values_equal(&left, &right)));
            } else if self.eat_op("!=") {
                let right = self.parse_relational(depth)?;
                left = ExprValue::Int(i64::from(!values_equal(&left, &right)));
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_relational(&mut self, depth: usize) -> Result<ExprValue, Unevaluatable> {
        let mut left = self.parse_unary(depth)?;
        loop {
            let op = if self.eat_op("<=") {
                "<="
            } else if self.eat_op(">=") {
                ">="
            } else if self.eat_op("<") {
                "<"
            } else if self.eat_op(">") {
                ">"
            } else {
                break;
            };
            let right = self.parse_unary(depth)?;
            let (ExprValue::Int(a), ExprValue::Int(b)) = (&left, &right) else {
                return Err(Unevaluatable);
            };
            let result = match op {
                "<=" => a <= b,
                ">=" => a >= b,
                "<" => a < b,
                ">" => a > b,
                _ => unreachable!(),
            };
            left = ExprValue::Int(i64::from(result));
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<ExprValue, Unevaluatable> {
        if self.eat_op("!") {
            if depth >= MAX_EXPR_DEPTH {
                return Err(Unevaluatable);
            }
            let value = self.parse_unary(depth + 1)?;
            return Ok(ExprValue::Int(i64::from(!value.truthy())));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<ExprValue, Unevaluatable> {
        match self.peek() {
            Some(ExprToken::LParen) => {
                if depth >= MAX_EXPR_DEPTH {
                    return Err(Unevaluatable);
                }
                self.pos += 1;
                let value = self.parse_or(depth + 1)?;
                if self.peek() != Some(&ExprToken::RParen) {
                    return Err(Unevaluatable);
                }
                self.pos += 1;
                Ok(value)
            }
            Some(ExprToken::Int(n)) => {
                let n = *n;
                self.pos += 1;
                Ok(ExprValue::Int(n))
            }
            Some(ExprToken::Str(s)) => {
                let s = s.clone();
                self.pos += 1;
                Ok(ExprValue::Str(s))
            }
            _ => Err(Unevaluatable),
        }
    }
}

/// Equality in `%if`: numeric when both sides are numbers, string
/// equality otherwise.
fn values_equal(a: &ExprValue, b: &ExprValue) -> bool {
    match (a, b) {
        (ExprValue::Int(x), ExprValue::Int(y)) => x == y,
        (ExprValue::Str(x), ExprValue::Str(y)) => x == y,
        (ExprValue::Int(x), ExprValue::Str(y)) | (ExprValue::Str(y), ExprValue::Int(x)) => {
            y.parse::<i64>().is_ok_and(|n| n == *x)
        }
    }
}

/// One logical line of a prjconf: physical lines joined by a
/// trailing `\`, with the first and last physical line
/// numbers (1-based).
pub struct LogicalLine {
    pub first: usize,
    pub last: usize,
    pub text: String,
}

/// Join the physical lines of `text` into logical lines: a
/// line ending in `\` continues on the next line, the
/// backslash dropped. obs-build (`Build::Rpm`, `parse`)
/// joins `%define` values and multi-line `%{?x:` conditions
/// this way; without the join a continuation line holding
/// `Prefer: x` would parse as a live directive inside the
/// macro body.
pub fn logical_lines(text: &str) -> Vec<LogicalLine> {
    let mut out: Vec<LogicalLine> = Vec::new();
    let mut current: Option<LogicalLine> = None;
    for (idx, physical) in text.lines().enumerate() {
        let lineno = idx + 1;
        let (part, continues) = match physical.strip_suffix('\\') {
            Some(rest) => (rest, true),
            None => (physical, false),
        };
        match &mut current {
            Some(line) => {
                line.text.push_str(part);
                line.last = lineno;
            }
            None => {
                current = Some(LogicalLine {
                    first: lineno,
                    last: lineno,
                    text: part.to_string(),
                });
            }
        }
        if !continues {
            // `current` is always open here: the match above either
            // extended the open line or opened a new one.
            if let Some(line) = current.take() {
                out.push(line);
            }
        }
    }
    if let Some(line) = current {
        out.push(line);
    }
    out
}

/// The standard macros `Build::read_config` seeds before parsing
/// (obs-build `Build.pm`, `$std_macros`), plus `_target_cpu` (the
/// repository architecture) and `_target_os` (`linux`). Without them,
/// `%ifarch %{ix86}` and `%if %{_target_cpu} == ...` — common idioms —
/// go unevaluatable and whole segments go uncertain.
impl PrjconfMacros {
    pub fn with_std_macros(arch: &str) -> PrjconfMacros {
        let mut table = PrjconfMacros::default();
        for (name, value) in [
            ("nil", ""),
            ("ix86", "i386 i486 i586 i686 pentium3 pentium4 athlon geode"),
            ("x86_64", "x86_64 x86_64_v2 x86_64_v3 x86_64_v4 amd64 em64t"),
            (
                "arm32",
                "armv3l armv4b armv4l armv4tl armv5tl armv5tel armv5tejl armv6l armv6hl armv7l armv7hl armv7hnl armv8l armv8hl armv8hnl armv8hcnl",
            ),
            ("arm", "%{arm32}"),
            (
                "arml",
                "armv3l armv4l armv5l armv5tel armv6l armv6hl armv7l armv7hl armv7hnl",
            ),
            ("armb", "armv4b armv5b armv5teb"),
            ("arm64", "aarch64"),
            ("mips32", "mips mipsel mipsr6 mipsr6el"),
            ("mips64", "mips64 mips64el mips64r6 mips64r6el"),
            ("mipseb", "mips mipsr6 mips64 mips64r6"),
            ("mipsel", "mipsel mipsr6el mips64el mips64r6el"),
            ("mips", "%{mips32} %{mips64}"),
            ("loongarch64", "loongarch64"),
            ("sparc", "sparc sparcv8 sparcv9 sparcv9v sparc64 sparc64v"),
            ("alpha", "alpha alphaev56 alphaev6 alphaev67"),
            ("power64", "ppc64 ppc64p7 ppc64le"),
            ("riscv32", "riscv32"),
            ("riscv64", "riscv64"),
            ("riscv128", "riscv128"),
            ("riscv", "%{riscv32} %{riscv64} %{riscv128}"),
        ] {
            table.define(name, value);
        }
        table.define("_target_cpu", arch);
        table.define("_target_os", "linux");
        table
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn macros(pairs: &[(&str, &str)]) -> PrjconfMacros {
        let mut table = PrjconfMacros::new();
        for (name, value) in pairs {
            table.define(name, value);
        }
        table
    }

    #[test]
    fn negated_marker_either_order_expands() {
        // `%{?!x:yes}` is the negated conditional in the
        // other marker order, as rpm reads it.
        let table = macros(&[]);
        assert_eq!(table.expand("%{?!x:yes}"), Ok("yes".to_string()));
        assert_eq!(table.expand("%{!?x:yes}"), Ok("yes".to_string()));
        let table = macros(&[("x", "1")]);
        assert_eq!(table.expand("%{?!x:yes}"), Ok(String::new()));
        let mut table = PrjconfMacros::new();
        table.mark_unknown("x");
        assert_eq!(table.expand("%{?!x:yes}"), Err(Unevaluatable));
    }

    #[test]
    fn classify_line_kinds() {
        assert_eq!(classify_line("  "), PrjconfLine::Blank);
        assert_eq!(classify_line("# comment"), PrjconfLine::Comment);
        assert_eq!(
            classify_line("%ifarch\tx86_64"),
            PrjconfLine::Conditional {
                kind: ConditionalKind::IfArch,
                argument: "x86_64",
            }
        );
        assert_eq!(
            classify_line("%else # other"),
            PrjconfLine::Conditional {
                kind: ConditionalKind::Else,
                argument: "# other",
            }
        );
        // Not conditionals in Build::Rpm::parse.
        assert_eq!(
            classify_line("%elifnarch x86_64"),
            PrjconfLine::IgnoredConditional {
                name: "elifnarch",
                argument: "x86_64",
            }
        );
        assert_eq!(
            classify_line("%elifnos linux"),
            PrjconfLine::IgnoredConditional {
                name: "elifnos",
                argument: "linux",
            }
        );
        // Exact-case and boundary rules: no invented branch.
        assert!(matches!(
            classify_line("%IF 1"),
            PrjconfLine::PercentLine { word: "IF", .. }
        ));
        assert!(matches!(
            classify_line("%if(x)"),
            PrjconfLine::PercentLine { .. }
        ));
        assert_eq!(classify_line("Macros:"), PrjconfLine::MacrosStart);
        assert_eq!(classify_line(" macros: "), PrjconfLine::MacrosStart);
        assert_eq!(classify_line(":Macros"), PrjconfLine::MacrosEnd);
        assert_eq!(
            classify_line("Prefer: foo bar"),
            PrjconfLine::Directive {
                name: "Prefer",
                value: "foo bar",
            }
        );
        assert_eq!(
            classify_line("%define flavor plain"),
            PrjconfLine::PercentLine {
                word: "define",
                argument: "flavor plain",
            }
        );
        assert_eq!(
            classify_line("just words"),
            PrjconfLine::Other("just words")
        );
        // A glued non-ASCII separator is not rpm whitespace:
        // no conditional, and no `define` word either.
        assert_eq!(
            classify_line("%define\u{a0}flavor plain"),
            PrjconfLine::PercentLine {
                word: "define\u{a0}flavor",
                argument: "plain",
            }
        );
    }

    #[test]
    fn parse_macro_definition_forms() {
        assert_eq!(
            parse_macro_definition("%define flavor plain"),
            Some(MacroDefinition {
                name: "flavor",
                value: "plain",
                parameterised: false,
            })
        );
        assert_eq!(
            parse_macro_definition("%global flavor plain"),
            Some(MacroDefinition {
                name: "flavor",
                value: "plain",
                parameterised: false,
            })
        );
        assert_eq!(
            parse_macro_definition("%flavor plain"),
            Some(MacroDefinition {
                name: "flavor",
                value: "plain",
                parameterised: false,
            })
        );
        assert_eq!(
            parse_macro_definition("%define helper(x) body"),
            Some(MacroDefinition {
                name: "helper",
                value: "body",
                parameterised: true,
            })
        );
        assert_eq!(parse_macro_definition("Prefer: foo"), None);
        assert_eq!(parse_macro_definition("%define"), None);
        // A parameterised shape with no base name defines
        // nothing.
        assert_eq!(parse_macro_definition("%define (x) v"), None);
        assert_eq!(parse_macro_definition("%(x) v"), None);
        // Non-ASCII whitespace does not separate `define`
        // from the name, nor indent the line: `flavor` is
        // not defined by either line.
        assert_eq!(
            parse_macro_definition("%define\u{a0}flavor plain").map(|definition| definition.name),
            Some("define\u{a0}flavor")
        );
        assert_eq!(parse_macro_definition("\u{a0}%define flavor plain"), None);
    }

    #[test]
    fn expand_handles_the_common_forms() {
        let table = macros(&[("foo", "bar"), ("empty", "")]);
        assert_eq!(table.expand("%{foo}").unwrap(), "bar");
        assert_eq!(table.expand("%foo").unwrap(), "bar");
        assert_eq!(table.expand("a%{foo}b").unwrap(), "abarb");
        assert_eq!(table.expand("%{?foo}").unwrap(), "bar");
        assert_eq!(table.expand("%{?missing}").unwrap(), "");
        assert_eq!(table.expand("%{?missing:yes}").unwrap(), "");
        assert_eq!(table.expand("%{?foo:yes}").unwrap(), "yes");
        assert_eq!(table.expand("%{!?missing:yes}").unwrap(), "yes");
        assert_eq!(table.expand("%{!?foo:yes}").unwrap(), "");
        assert_eq!(table.expand("%{foo:-def}").unwrap(), "bar");
        assert_eq!(table.expand("%{missing:-def}").unwrap(), "def");
        assert_eq!(table.expand("%{empty:-def}").unwrap(), "def");
        assert_eq!(table.expand("100%%").unwrap(), "100%");
        assert!(table.expand("%{missing}").is_err());
        assert!(table.expand("%missing").is_err());
        assert!(table.expand("%{foo:+x}").is_err());
    }

    #[test]
    fn expand_sub_substring_form() {
        let table = macros(&[("_project", "openSUSE:Factory")]);
        assert_eq!(table.expand("%{sub %_project 1 8}").unwrap(), "openSUSE");
        assert_eq!(table.expand("%{sub %_project 10 7}").unwrap(), "Factory");
        assert!(table.expand("%{sub %_project 0 8}").is_err());
        assert!(table.expand("%{sub %missing 1 8}").is_err());
        assert!(table.expand("%{sub _project 1 8}").is_err());
        assert!(table.expand("%{sub %_project 1}").is_err());
        let mut unknown = macros(&[]);
        unknown.mark_unknown("_project");
        assert!(unknown.expand("%{sub %_project 1 8}").is_err());
        assert!(unknown.expand("%{?_project}").is_err());
    }

    #[test]
    fn expand_caps_expanded_length() {
        // One macro value may not expand past 1 MiB: two
        // 600 KiB values side by side are unevaluatable, one
        // alone is not.
        let big = "x".repeat(600_000);
        let table = macros(&[("big", &big), ("two", "%{big}%{big}")]);
        assert_eq!(table.expand("%{big}").unwrap().len(), 600_000);
        assert!(table.expand("%{two}").is_err());
    }

    #[test]
    fn expand_caps_expanded_bytes_per_evaluation() {
        // One 1 MiB value expanded once per call on one
        // table: each call is under the per-call length cap,
        // so only the per-evaluation byte budget can refuse
        // the fifth call.
        let big = "x".repeat(1 << 20);
        let table = macros(&[("big", &big)]);
        assert_eq!(table.expand("%{big}").unwrap().len(), 1 << 20);
        for _ in 0..3 {
            assert_eq!(table.expand("%{big}").unwrap().len(), 1 << 20);
        }
        assert!(table.expand("%{big}").is_err());
        table.reset_budgets();
        assert_eq!(table.expand("%{big}").unwrap().len(), 1 << 20);
    }

    #[test]
    fn eval_condition_handles_comparisons_and_logic() {
        let table = macros(&[("arch", "x86_64")]);
        assert!(table.eval_condition("1").unwrap());
        assert!(!table.eval_condition("0").unwrap());
        assert!(table.eval_condition("1 == 1").unwrap());
        assert!(!table.eval_condition("1 == 2").unwrap());
        assert!(table.eval_condition("1 != 2").unwrap());
        assert!(table.eval_condition("5 > 3").unwrap());
        assert!(table.eval_condition("3 <= 3").unwrap());
        assert!(!table.eval_condition("1 && 0").unwrap());
        assert!(table.eval_condition("1 || 0").unwrap());
        assert!(table.eval_condition("!0").unwrap());
        assert!(table.eval_condition("%{arch} == \"x86_64\"").unwrap());
        assert!(!table.eval_condition("%{arch} == \"aarch64\"").unwrap());
        assert!(
            table
                .eval_condition("(%{arch} == \"x86_64\") && 1")
                .unwrap()
        );
        // A relational comparison of non-numeric strings is
        // unevaluatable, never guessed.
        assert!(table.eval_condition("\"a\" > \"b\"").is_err());
        assert!(table.eval_condition("15.6 > 15").is_err());
        assert!(table.eval_condition("%{missing} == 1").is_err());
        // The definedness shape prjconf writes for project
        // identity macros.
        assert!(!table.eval_condition("0%{?missing}").unwrap());
        let defined = macros(&[("stage", "1")]);
        assert!(defined.eval_condition("0%{?stage}").unwrap());
    }

    #[test]
    fn eval_conditional_forms_and_missing_argument() {
        let table = PrjconfMacros::with_std_macros("x86_64");
        assert_eq!(
            table.eval_conditional(ConditionalKind::IfArch, "%ix86", "i686"),
            Ok(true)
        );
        assert_eq!(
            table.eval_conditional(ConditionalKind::IfArch, "%ix86", "x86_64"),
            Ok(false)
        );
        assert_eq!(
            table.eval_conditional(ConditionalKind::IfNArch, "aarch64", "x86_64"),
            Ok(true)
        );
        assert_eq!(
            table.eval_conditional(ConditionalKind::IfOs, "linux", "x86_64"),
            Ok(true)
        );
        assert_eq!(
            table.eval_conditional(ConditionalKind::IfNoOs, "linux", "x86_64"),
            Ok(false)
        );
        assert_eq!(
            table.eval_conditional(ConditionalKind::IfArch, "", "x86_64"),
            Err(ConditionError::MissingArgument)
        );
        assert_eq!(
            table.eval_conditional(ConditionalKind::If, " ", "x86_64"),
            Err(ConditionError::MissingArgument)
        );
        assert!(matches!(
            table.eval_conditional(ConditionalKind::IfArch, "%unknown", "x86_64"),
            Err(ConditionError::Unevaluatable(_))
        ));
        assert!(matches!(
            table.eval_conditional(ConditionalKind::Else, "", "x86_64"),
            Err(ConditionError::Unevaluatable(_))
        ));
        // A non-ASCII space is not rpm whitespace, so it is
        // an (unevaluatable) argument, not a missing one.
        assert!(matches!(
            table.eval_conditional(ConditionalKind::If, "\u{a0}", "x86_64"),
            Err(ConditionError::Unevaluatable(_))
        ));
    }

    #[test]
    fn eval_conditional_target_os_unknown_and_indirect() {
        // `_target_os` marked unknown (defined or undefined
        // inside an uncertain segment): `%ifos` / `%ifnos`
        // are unevaluatable, never defaulted to `linux`.
        let mut unknown = PrjconfMacros::with_std_macros("x86_64");
        unknown.mark_unknown("_target_os");
        for kind in [
            ConditionalKind::IfOs,
            ConditionalKind::ElifOs,
            ConditionalKind::IfNoOs,
        ] {
            assert!(
                matches!(
                    unknown.eval_conditional(kind, "linux", "x86_64"),
                    Err(ConditionError::Unevaluatable(_))
                ),
                "{kind:?}"
            );
        }
        // An indirect `_target_os` value is expanded before
        // matching, not compared raw.
        let mut indirect = PrjconfMacros::with_std_macros("x86_64");
        indirect.define("_repository", "images");
        indirect.define("_target_os", "%{_repository}");
        assert_eq!(
            indirect.eval_conditional(ConditionalKind::IfOs, "images", "x86_64"),
            Ok(true)
        );
        assert_eq!(
            indirect.eval_conditional(ConditionalKind::IfOs, "linux", "x86_64"),
            Ok(false)
        );
        assert_eq!(
            indirect.eval_conditional(ConditionalKind::IfNoOs, "images", "x86_64"),
            Ok(false)
        );
        // An indirect value referencing an undefined name is
        // unevaluatable, not a silent non-match.
        let mut dangling = PrjconfMacros::with_std_macros("x86_64");
        dangling.define("_target_os", "%{_repository}");
        assert!(matches!(
            dangling.eval_conditional(ConditionalKind::IfNoOs, "images", "x86_64"),
            Err(ConditionError::Unevaluatable(_))
        ));
        // Absent `_target_os` keeps the documented `linux`
        // default.
        let bare = PrjconfMacros::new();
        assert_eq!(
            bare.eval_conditional(ConditionalKind::IfOs, "linux", "x86_64"),
            Ok(true)
        );
        assert_eq!(
            bare.eval_conditional(ConditionalKind::IfNoOs, "linux", "x86_64"),
            Ok(false)
        );
    }

    #[test]
    fn logical_lines_join_continuations() {
        let lines = logical_lines("%define foo a\\\n  b\nPrefer: x\n");
        assert_eq!(lines.len(), 2);
        assert_eq!((lines[0].first, lines[0].last), (1, 2));
        assert_eq!(lines[0].text, "%define foo a  b");
        assert_eq!(lines[1].text, "Prefer: x");
        // A final line ending in a backslash drops it.
        assert_eq!(logical_lines("Prefer: foo \\")[0].text, "Prefer: foo ");
    }
    #[test]
    fn conditional_expansion_validates_tail_and_emptiness() {
        let table = macros(&[("foo", "bar"), ("emptyish", "%{nil}"), ("nil", "")]);
        assert_eq!(table.expand("%{?foo:}"), Ok("bar".to_string()));
        assert_eq!(table.expand("%{?foo-bar:baz}"), Err(Unevaluatable));
        assert_eq!(table.expand("%{?foo bar}"), Err(Unevaluatable));
        assert_eq!(table.expand("%{emptyish:-def}"), Ok("def".to_string()));
        assert_eq!(table.expand("%{!?missing}"), Ok(String::new()));
        assert_eq!(table.expand("%{?!missing}"), Ok(String::new()));
        assert_eq!(table.expand("%{!?foo}"), Ok(String::new()));
        assert_eq!(table.expand("%{:-def}"), Err(Unevaluatable));
    }
}
