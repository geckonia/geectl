//! Drift guard for the hand-written validator man pages.
//!
//! The geectl man pages and completions are generated from the
//! clap command and guarded by the assets-drift CI step. The two
//! validator binaries parse their arguments by hand, so their
//! man pages under `man/` are written by hand too and nothing
//! tied them to the binaries: an option could be added, renamed
//! or dropped on either side and the page would keep describing
//! the old surface. This guard ties each page to the binary it
//! documents, in both directions:
//!
//! - the options in the page's SYNOPSIS and OPTIONS sections
//!   equal the option literals the binary's argument parser
//!   accepts (the exact `"--force"` / `"-h"` string literals in
//!   its source);
//! - the value choices the page documents (`tumbleweed|release`)
//!   equal the non-option literals the parser matches, whether
//!   as `Some("...")`, a match arm (guarded, or-pattern, tuple
//!   and constructor arms included), a comparison, a `matches!`
//!   pattern, a membership array (`["..."].contains(...)`), or
//!   a const/static/let binding matched in one of those
//!   positions;
//! - the EXIT STATUS codes equal the codes the binary returns
//!   through `ExitCode` or `process::exit`;
//! - for `opensuse-source-check`, the options, choices and exit
//!   codes also equal the ones its `--help` usage text names;
//! - the crate README names exactly the union of both pages'
//!   options;
//! - every documented option is probed against the built
//!   binary: it is not refused as unknown, an option documented
//!   with a value refuses a missing value, and a documented
//!   choice is accepted while an undocumented one is refused.
//!
//! The extraction reads the plausible shapes these files use.
//! Removing or moving the documented surface fails closed: a
//! parser rewritten around a derive macro or a helper call
//! yields no matching literals here, the sets stop matching,
//! and the guard must be taught the new shape instead of
//! passing silently. A shape the extraction cannot read is a
//! problem entry naming it, never a silently missing entry: an
//! unknown exit shape (`ExitCode::from(CONST)`, an unknown
//! `ExitCode` variant), a const/static string built by a
//! non-literal expression, and a single-token const/static
//! string or string array nothing matches as a choice (a
//! usage or message constant carries whitespace and is prose,
//! not surface). The bound is an added choice matched only
//! through a shape not listed above, such as a helper call
//! taking the literal: that contributes no choice here, so a
//! new matching shape must be taught to the extraction in the
//! same change that introduces it.

#![cfg(feature = "registry")]
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Output};

const CHECK_MAN: &str = include_str!("../man/opensuse-source-check.1");
const SERVICE_MAN: &str = include_str!("../man/source_validator.1");
const CHECK_SRC: &str = include_str!("../src/bin/opensuse-source-check.rs");
const SERVICE_SRC: &str = include_str!("../src/bin/source_validator.rs");
const README: &str = include_str!("../README.md");

/// One OPTIONS entry: the option spellings it documents and the
/// value placeholder after them, when it takes a value.
struct Entry {
    options: Vec<String>,
    value: Option<String>,
}

/// The CLI surface a man page documents.
struct ManPage {
    entries: Vec<Entry>,
    options: BTreeSet<String>,
    synopsis_options: BTreeSet<String>,
    choices: BTreeSet<String>,
    synopsis_choices: BTreeSet<String>,
    exit_codes: BTreeSet<u8>,
}

/// Roff escapes in these pages: font switches and escaped
/// hyphens. Stripping them leaves the plain option spellings.
fn normalize_man(man: &str) -> String {
    man.replace("\\fB", "")
        .replace("\\fR", "")
        .replace("\\fI", "")
        .replace("\\fP", "")
        .replace("\\-", "-")
}

/// The lines of one `.SH` section, without the header line.
fn section<'a>(normalized: &'a str, name: &str) -> Vec<&'a str> {
    let mut lines = Vec::new();
    let mut inside = false;
    for line in normalized.lines() {
        if let Some(header) = line.strip_prefix(".SH ") {
            inside = header.trim().trim_matches('"') == name;
            continue;
        }
        if inside {
            lines.push(line);
        }
    }
    lines
}

/// Option tokens in plain text, in order. A token starts at a
/// `-` that does not continue a word, so the hyphens inside
/// `opensuse-source-check` or `pre-submission` never count.
fn option_tokens(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let starts_token =
            chars[i] == '-' && (i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '-'));
        if starts_token && chars.get(i + 1) == Some(&'-') {
            // Long option: -- followed by letters, digits and
            // hyphens (`--sha256`, `--Force`), not ending in a
            // hyphen.
            let mut end = i + 2;
            while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '-') {
                end += 1;
            }
            let token: String = chars[i..end].iter().collect();
            let token = token.trim_end_matches('-');
            if token.len() > 2 {
                tokens.push(token.to_string());
            }
            i = end.max(i + 1);
        } else if starts_token
            && chars.get(i + 1).is_some_and(|c| c.is_ascii_alphanumeric())
            && chars.get(i + 2).is_none_or(|c| !c.is_ascii_alphanumeric())
        {
            tokens.push(format!("-{}", chars[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }
    tokens
}

fn option_set(text: &str) -> BTreeSet<String> {
    option_tokens(text).into_iter().collect()
}

/// Value choices written as `tumbleweed|release` in a synopsis
/// or usage line. Option alternations (`-h|--help`) are not
/// value choices and are skipped.
fn choices_in(text: &str) -> BTreeSet<String> {
    let mut choices = BTreeSet::new();
    for word in text.split_whitespace() {
        let word = word.trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | ','));
        if !word.contains('|') || word.starts_with('-') {
            continue;
        }
        for part in word.split('|') {
            if !part.is_empty()
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                choices.insert(part.to_string());
            }
        }
    }
    choices
}

/// Parse the surface a man page documents.
fn parse_man(man: &str) -> ManPage {
    let normalized = normalize_man(man);
    let synopsis = section(&normalized, "SYNOPSIS").join("\n");
    let mut entries = Vec::new();
    let mut lines = section(&normalized, "OPTIONS").into_iter().peekable();
    while let Some(line) = lines.next() {
        if line.trim() != ".TP" {
            continue;
        }
        // The header is the first non-empty line after .TP; the
        // description below it is prose, not surface.
        let Some(header) = lines.by_ref().find(|line| !line.trim().is_empty()) else {
            break;
        };
        let options = option_tokens(header);
        let value_words: Vec<&str> = header
            .split_whitespace()
            .map(|word| word.trim_end_matches(','))
            .filter(|word| !word.starts_with('-'))
            .collect();
        let value = if value_words.is_empty() {
            None
        } else {
            Some(value_words.join(" "))
        };
        entries.push(Entry { options, value });
    }
    let options: BTreeSet<String> = entries
        .iter()
        .flat_map(|entry| entry.options.iter().cloned())
        .collect();
    let choices: BTreeSet<String> = entries
        .iter()
        .filter_map(|entry| entry.value.as_deref())
        .flat_map(choices_in)
        .collect();
    let exit_codes: BTreeSet<u8> = section(&normalized, "EXIT STATUS")
        .iter()
        .filter_map(|line| line.trim().strip_prefix(".B "))
        .filter_map(|code| code.trim().parse().ok())
        .collect();
    ManPage {
        entries,
        options,
        synopsis_options: option_set(&synopsis),
        choices,
        synopsis_choices: choices_in(&synopsis),
        exit_codes,
    }
}

/// The string literals in a binary's source, each with the
/// byte span it occupies (quotes included), so callers can
/// read the shape around it. Escaped quotes do not end a
/// literal; a raw string or a literal spanning shapes this
/// scan does not read yields no match and the comparison
/// fails closed.
fn string_literals(src: &str) -> Vec<(String, usize, usize)> {
    let chars: Vec<(usize, char)> = src.char_indices().collect();
    let mut literals = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].1 != '"' {
            i += 1;
            continue;
        }
        let start = chars[i].0;
        let mut literal = String::new();
        i += 1;
        while i < chars.len() && chars[i].1 != '"' {
            if chars[i].1 == '\\' && i + 1 < chars.len() {
                literal.push(chars[i + 1].1);
                i += 2;
            } else {
                literal.push(chars[i].1);
                i += 1;
            }
        }
        let end = chars.get(i).map_or(src.len(), |(at, _)| at + 1);
        i += 1;
        literals.push((literal, start, end));
    }
    literals
}

fn is_option_literal(literal: &str) -> bool {
    if let Some(long) = literal.strip_prefix("--") {
        !long.is_empty()
            && !long.ends_with('-')
            && long.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    } else if let Some(short) = literal.strip_prefix('-') {
        short.len() == 1 && short.chars().all(|c| c.is_ascii_alphanumeric())
    } else {
        false
    }
}

/// The options the parser accepts: the exact option-shaped
/// string literals in the binary's source. Error strings that
/// merely mention an option (`"--force given twice"`) are not
/// exact literals and do not count.
fn source_options(src: &str) -> BTreeSet<String> {
    string_literals(src)
        .into_iter()
        .map(|(literal, _, _)| literal)
        .filter(|literal| is_option_literal(literal))
        .collect()
}

/// The byte length of the string literal at the start of
/// `rest`, quotes included, when one starts there.
fn skip_literal(rest: &str) -> Option<usize> {
    if !rest.starts_with('"') {
        return None;
    }
    let mut chars = rest[1..].char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => return Some(at + 2),
            _ => {}
        }
    }
    None
}

/// The byte length of the identifier at the start of `rest`,
/// when one starts there.
fn skip_ident(rest: &str) -> Option<usize> {
    let len: usize = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .map(char::len_utf8)
        .sum();
    (len > 0).then_some(len)
}

/// Whether a match guard ends in the arm arrow: scan the guard
/// expression, skipping literals and nested brackets, for the
/// `=>` at the guard's own level. A comma, semicolon or
/// closing bracket first means this was not an arm guard (a
/// `matches!` guard, say), not a choice arm.
fn guard_arm_follows(rest: &str) -> bool {
    let mut depth = 0i32;
    let mut chars = rest.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => {
                let Some(len) = skip_literal(&rest[at..]) else {
                    return false;
                };
                while chars.peek().is_some_and(|(next, _)| *next < at + len) {
                    chars.next();
                }
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            '=' if depth == 0 && chars.peek().is_some_and(|(_, next)| *next == '>') => {
                return true;
            }
            ',' | ';' if depth == 0 => return false,
            _ => {}
        }
    }
    false
}

/// Whether a comma continues a bracketed pattern (tuple, slice
/// or struct) ending in the arm arrow: the arrow counts only
/// after a closing bracket drops below the literal's own
/// level, so a literal in an arm body followed by the next
/// arm's arrow does not count.
fn tuple_arm_follows(rest: &str) -> bool {
    let mut depth = 0i32;
    let mut chars = rest.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => {
                let Some(len) = skip_literal(&rest[at..]) else {
                    return false;
                };
                while chars.peek().is_some_and(|(next, _)| *next < at + len) {
                    chars.next();
                }
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '=' if chars.peek().is_some_and(|(_, next)| *next == '>') => {
                return depth < 0;
            }
            // A comma below the literal's level is the arm
            // separator after a bracketed arm body, not part
            // of a pattern: the next arm's arrow is not this
            // literal's.
            ',' if depth < 0 => return false,
            ';' if depth <= 0 => return false,
            _ => {}
        }
    }
    false
}

/// Whether the text after a literal or binding continues a
/// match arm: `=>` directly, a guard ending in `=>`, an
/// or-pattern of further literals or bindings ending in either,
/// a constructor/tuple/slice/struct closer, or a comma inside
/// a bracketed pattern.
fn arm_follows(rest: &str) -> bool {
    let mut rest = rest.trim_start();
    loop {
        if rest.starts_with("=>") {
            return true;
        }
        if let Some(after) = rest.strip_prefix("if")
            && after
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
        {
            return guard_arm_follows(after);
        }
        if let Some(after) = rest.strip_prefix('|')
            && !after.starts_with('|')
        {
            rest = after.trim_start();
            let Some(len) = skip_literal(rest).or_else(|| skip_ident(rest)) else {
                return false;
            };
            rest = rest[len..].trim_start();
            continue;
        }
        if rest.starts_with([')', ']', '}']) {
            rest = rest[1..].trim_start();
            continue;
        }
        if rest.starts_with(',') {
            return tuple_arm_follows(rest);
        }
        return false;
    }
}

/// Whether the text after an array element finishes a
/// membership array: further literal or binding elements, the
/// closing bracket, then `.contains(...)` or an
/// `.iter().any(...)` / `.into_iter().any(...)` receiver.
fn membership_array_follows(rest: &str) -> bool {
    let mut rest = rest.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix(',') {
            rest = after.trim_start();
            if rest.starts_with(']') {
                continue;
            }
            let Some(len) = skip_literal(rest).or_else(|| skip_ident(rest)) else {
                return false;
            };
            rest = rest[len..].trim_start();
            continue;
        }
        let Some(after) = rest.strip_prefix(']') else {
            return false;
        };
        let receiver: String = after
            .chars()
            .filter(|c| !c.is_whitespace())
            .take(24)
            .collect();
        return receiver.starts_with(".contains(")
            || receiver.starts_with(".iter().any(")
            || receiver.starts_with(".into_iter().any(");
    }
}

/// Whether `pos` falls inside one of the string literals.
fn in_literal(pos: usize, literals: &[(String, usize, usize)]) -> bool {
    literals
        .iter()
        .any(|(_, start, end)| *start <= pos && pos < *end)
}

/// The start positions of `word` as a whole word outside any
/// string literal.
fn word_positions(src: &str, word: &str, literals: &[(String, usize, usize)]) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut rest = src;
    let mut offset = 0;
    while let Some(at) = rest.find(word) {
        let pos = offset + at;
        let before_ok = src[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        let after_ok = src[pos + word.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        if before_ok && after_ok && !in_literal(pos, literals) {
            positions.push(pos);
        }
        offset = pos + word.len();
        rest = &src[offset..];
    }
    positions
}

/// The pattern spans of every `matches!(scrutinee, pattern)`
/// in the source: from just after the first top-level comma
/// to the closing parenthesis. A literal or binding inside
/// the pattern side is a matched choice.
fn matches_pattern_spans(src: &str, literals: &[(String, usize, usize)]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for pos in word_positions(src, "matches", literals) {
        let after = src[pos + "matches".len()..].trim_start();
        let Some(after) = after.strip_prefix('!') else {
            continue;
        };
        let after = after.trim_start();
        let Some(after) = after.strip_prefix('(') else {
            continue;
        };
        let open = src.len() - after.len() - 1;
        let mut depth = 0i32;
        let mut comma = None;
        let mut chars = src[open..].char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            match c {
                '"' => {
                    let Some(len) = skip_literal(&src[open + at..]) else {
                        break;
                    };
                    while chars.peek().is_some_and(|(next, _)| *next < at + len) {
                        chars.next();
                    }
                }
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(comma) = comma {
                            spans.push((comma + 1, open + at));
                        }
                        break;
                    }
                }
                ',' if depth == 1 && comma.is_none() => comma = Some(open + at),
                _ => {}
            }
        }
    }
    spans
}

/// One const/static/let string or string-array binding.
struct Binding {
    kind: &'static str,
    name: String,
    name_span: (usize, usize),
    values: Vec<String>,
    array: bool,
    constant: bool,
    resolved: bool,
}

/// The const/static/let string and string-array bindings in
/// the source, plus a problem entry for every const/static
/// string shape the extraction cannot read (a `concat!(...)`
/// value, an array element naming no binding in the file).
/// A binding contributes its values as choices only when a use
/// matches it as one; see [`source_choices`].
fn string_bindings(src: &str, literals: &[(String, usize, usize)]) -> (Vec<Binding>, Vec<String>) {
    let mut bindings = Vec::new();
    let mut problems = Vec::new();
    // Array element identifiers, resolved once every binding is
    // known: (binding index, element name).
    let mut elements: Vec<(usize, String)> = Vec::new();
    for (keyword, constant) in [("const", true), ("static", true), ("let", false)] {
        for pos in word_positions(src, keyword, literals) {
            let mut rest = &src[pos + keyword.len()..];
            let mut offset = pos + keyword.len();
            let trimmed = rest.trim_start();
            offset += rest.len() - trimmed.len();
            rest = trimmed;
            if let Some(after) = rest.strip_prefix("mut")
                && after.chars().next().is_some_and(char::is_whitespace)
            {
                let trimmed = after.trim_start();
                offset += rest.len() - trimmed.len();
                rest = trimmed;
            }
            let Some(name_len) = skip_ident(rest) else {
                continue;
            };
            let name = rest[..name_len].to_string();
            let name_span = (offset, offset + name_len);
            let after_name = rest[name_len..].trim_start();
            // `const fn`, `let Some(x) = ...` and friends are
            // not string bindings.
            let (type_name, value) = if let Some(typed) = after_name.strip_prefix(':') {
                let Some(eq) = typed.find('=') else {
                    continue;
                };
                if typed[eq..].starts_with("==") || typed[eq..].starts_with("=>") {
                    continue;
                }
                (typed[..eq].trim(), typed[eq + 1..].trim_start())
            } else if let Some(value) = after_name.strip_prefix('=') {
                if value.starts_with('=') || value.starts_with('>') {
                    continue;
                }
                ("", value.trim_start())
            } else {
                continue;
            };
            let value_pos = src.len() - value.len();
            if value.starts_with('"') {
                let Some((literal, _, _)) =
                    literals.iter().find(|(_, start, _)| *start == value_pos)
                else {
                    continue;
                };
                bindings.push(Binding {
                    kind: keyword,
                    name,
                    name_span,
                    values: vec![literal.clone()],
                    array: false,
                    constant,
                    resolved: false,
                });
            } else if value.starts_with("&[")
                || value.starts_with('[')
                || value.starts_with("vec![")
            {
                let open = value.find('[').expect("array value has a bracket");
                let mut depth = 0i32;
                let mut close = None;
                let mut chars = value[open..].char_indices().peekable();
                while let Some((at, c)) = chars.next() {
                    match c {
                        '"' => {
                            let Some(len) = skip_literal(&value[open + at..]) else {
                                break;
                            };
                            while chars.peek().is_some_and(|(next, _)| *next < at + len) {
                                chars.next();
                            }
                        }
                        '[' => depth += 1,
                        ']' => {
                            depth -= 1;
                            if depth == 0 {
                                close = Some(open + at);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(close) = close else { continue };
                let inside = &value[open + 1..close];
                let inside_pos = value_pos + open + 1;
                let values: Vec<String> = literals
                    .iter()
                    .filter(|(_, start, _)| {
                        inside_pos <= *start && *start < inside_pos + inside.len()
                    })
                    .map(|(literal, _, _)| literal.clone())
                    .collect();
                // A let array of plain variables is not surface;
                // a typed const/static array is, literal or not.
                if values.is_empty() && !(constant && type_name.contains("[&str")) {
                    continue;
                }
                let index = bindings.len();
                for element in inside.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                    if !element.is_empty()
                        && element
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    {
                        elements.push((index, element.to_string()));
                    }
                }
                bindings.push(Binding {
                    kind: keyword,
                    name,
                    name_span,
                    values,
                    array: true,
                    constant,
                    resolved: false,
                });
            } else if constant && (type_name.contains("&str") || type_name.contains("[&str")) {
                problems.push(format!(
                    "choices: unrecognised shape {keyword} {name}: {type_name} = ..."
                ));
            }
        }
    }
    // Resolve array elements naming a string binding in the
    // file. A screaming element of a const/static array naming
    // no binding is a shape the extraction cannot read.
    let string_values: Vec<(String, Vec<String>)> = bindings
        .iter()
        .filter(|binding| !binding.array)
        .map(|binding| (binding.name.clone(), binding.values.clone()))
        .collect();
    for (index, element) in elements {
        if let Some((_, values)) = string_values.iter().find(|(name, _)| *name == element) {
            let values = values.clone();
            bindings[index].values.extend(values);
        } else if bindings[index].constant
            && element.chars().any(|c| c.is_ascii_alphabetic())
            && element
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            problems.push(format!(
                "choices: unrecognised shape {} {} element {element}",
                bindings[index].kind, bindings[index].name
            ));
        }
    }
    (bindings, problems)
}

/// The value choices the parser matches, plus a problem entry
/// for every choice shape the extraction cannot read. Reads
/// non-option literals matched as `Some("...")`, as a match
/// arm (plain, guarded, or-pattern, tuple and constructor
/// arms), by comparison (`value == "..."`, `.eq(...)`), in a
/// `matches!` pattern, in a membership array
/// (`["...", ...].contains(...)`), or in a let-pattern, and
/// const/static/let bindings matched in any of those
/// positions. A literal in any other position (an error
/// message, a usage string) is not a choice. A single-token
/// const/static string or string array nothing matches as a
/// choice is a problem entry: surface must not wait unwired
/// or describe a choice the parser never accepts.
fn source_choices(src: &str) -> (BTreeSet<String>, Vec<String>) {
    let literals = string_literals(src);
    let spans = matches_pattern_spans(src, &literals);
    let in_matches = |pos: usize| spans.iter().any(|(start, end)| *start <= pos && pos < *end);
    let mut choices = BTreeSet::new();
    for (literal, start, end) in &literals {
        if literal.is_empty() || is_option_literal(literal) {
            continue;
        }
        let before = src[..*start].trim_end();
        let after = src[*end..].trim_start();
        let let_pattern = before.split_whitespace().next_back() == Some("let")
            && after.starts_with('=')
            && !after.starts_with("==")
            && !after.starts_with("=>");
        if before.ends_with("Some(")
            || before.ends_with("==")
            || before.ends_with("!=")
            || before.ends_with(".eq(")
            || before.ends_with(".eq_ignore_ascii_case(")
            || after.starts_with("==")
            || after.starts_with("!=")
            || after.starts_with(".eq(")
            || after.starts_with(".eq_ignore_ascii_case(")
            || let_pattern
            || in_matches(*start)
            || arm_follows(&src[*end..])
            || membership_array_follows(&src[*end..])
        {
            choices.insert(literal.clone());
        }
    }
    let (mut bindings, mut problems) = string_bindings(src, &literals);
    let definition_spans: Vec<(usize, usize)> =
        bindings.iter().map(|binding| binding.name_span).collect();
    for binding in &mut bindings {
        for pos in word_positions(src, &binding.name, &literals) {
            if definition_spans.contains(&(pos, pos + binding.name.len())) {
                continue;
            }
            let before = src[..pos].trim_end();
            if before.ends_with('.') && !before.ends_with("..") {
                continue;
            }
            let after = src[pos + binding.name.len()..].trim_start();
            let let_pattern = before.split_whitespace().next_back() == Some("let")
                && after.starts_with('=')
                && !after.starts_with("==")
                && !after.starts_with("=>");
            let membership_receiver = binding.array
                && (after.starts_with(".contains(")
                    || after.starts_with(".iter().any(")
                    || after.starts_with(".into_iter().any("));
            if before.ends_with("Some(")
                || before.ends_with("==")
                || before.ends_with("!=")
                || before.ends_with(".eq(")
                || before.ends_with(".eq_ignore_ascii_case(")
                || after.starts_with("==")
                || after.starts_with("!=")
                || after.starts_with(".eq(")
                || after.starts_with(".eq_ignore_ascii_case(")
                || let_pattern
                || membership_receiver
                || in_matches(pos)
                || arm_follows(&src[pos + binding.name.len()..])
                || membership_array_follows(&src[pos + binding.name.len()..])
            {
                binding.resolved = true;
                for value in &binding.values {
                    if !value.is_empty() && !is_option_literal(value) {
                        choices.insert(value.clone());
                    }
                }
            }
        }
    }
    for binding in &bindings {
        if binding.constant && !binding.resolved {
            for value in &binding.values {
                if !value.is_empty()
                    && !is_option_literal(value)
                    && !value.chars().any(char::is_whitespace)
                {
                    problems.push(format!(
                        "choices: unrecognised shape {} {} = {value:?} is not matched as a choice",
                        binding.kind, binding.name
                    ));
                    break;
                }
            }
        }
    }
    (choices, problems)
}

/// The code inside one `ExitCode::from(...)` / `exit(...)`
/// call, when the argument is a plain number that fits the
/// documented `u8` set. Anything else is a problem naming the
/// shape: a constant or expression the extraction cannot read
/// must fail closed, not contribute no code.
fn call_exit_code(
    src: &str,
    open_paren: usize,
    shape: &str,
    codes: &mut BTreeSet<u8>,
    problems: &mut Vec<String>,
) {
    let rest = &src[open_paren + 1..];
    let Some(close) = rest.find(')') else {
        problems.push(format!("exit codes: unrecognised shape {shape}(..."));
        return;
    };
    let arg = rest[..close].trim();
    let digits = arg
        .strip_suffix("u8")
        .or_else(|| arg.strip_suffix("i32"))
        .unwrap_or(arg);
    match digits.parse::<u8>() {
        Ok(code) if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) => {
            codes.insert(code);
        }
        _ => problems.push(format!("exit codes: unrecognised shape {shape}({arg})")),
    }
}

/// The exit codes the binary returns, plus a problem entry for
/// every exit shape the extraction cannot read. Reads
/// `ExitCode::SUCCESS` / `FAILURE` / `from(<number>)` and
/// `process::exit(<number>)` (bare `exit(...)` included); an
/// unknown variant, a constant, or an expression is named as
/// unrecognised instead of passing silently.
fn source_exit_codes(src: &str) -> (BTreeSet<u8>, Vec<String>) {
    let mut codes = BTreeSet::new();
    let mut problems = Vec::new();
    let mut rest = src;
    let mut offset = 0;
    while let Some(at) = rest.find("ExitCode::") {
        let after = &rest[at + "ExitCode::".len()..];
        let ident: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        match ident.as_str() {
            "SUCCESS" => {
                codes.insert(0);
            }
            "FAILURE" => {
                codes.insert(1);
            }
            "from" => {
                let paren = offset + at + "ExitCode::from".len();
                if src[paren..].starts_with('(') {
                    call_exit_code(src, paren, "ExitCode::from", &mut codes, &mut problems);
                } else {
                    problems.push("exit codes: unrecognised shape ExitCode::from".to_string());
                }
            }
            _ => problems.push(format!("exit codes: unrecognised shape ExitCode::{ident}")),
        }
        let advance = at + "ExitCode::".len() + ident.len().max(1);
        offset += advance;
        rest = &rest[advance..];
    }
    let mut rest = src;
    let mut offset = 0;
    while let Some(at) = rest.find("exit(") {
        let before = &src[..offset + at];
        // `process::exit(` and a bare `exit(` count; a method
        // or a longer function name ending in `exit` does not.
        let shape = if before.ends_with("std::process::") {
            Some("std::process::exit")
        } else if before.ends_with("process::") {
            Some("process::exit")
        } else if before
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':')))
        {
            Some("exit")
        } else {
            None
        };
        if let Some(shape) = shape {
            call_exit_code(
                src,
                offset + at + "exit".len(),
                shape,
                &mut codes,
                &mut problems,
            );
        }
        offset += at + "exit(".len();
        rest = &rest[at + "exit(".len()..];
    }
    (codes, problems)
}

fn set_diff(label: &str, documented: &BTreeSet<String>, actual: &BTreeSet<String>) -> Vec<String> {
    let mut problems = Vec::new();
    for item in documented.difference(actual) {
        problems.push(format!("{label}: {item} is documented but not accepted"));
    }
    for item in actual.difference(documented) {
        problems.push(format!("{label}: {item} is accepted but not documented"));
    }
    problems
}

/// Every way a man page disagrees with the binary source it
/// documents. Empty means the page matches the parser surface.
fn man_problems(binary: &str, man: &str, src: &str) -> Vec<String> {
    let page = parse_man(man);
    let mut problems = Vec::new();
    let normalized = normalize_man(man);
    let title = normalized.lines().next().unwrap_or_default();
    if !title.starts_with(&format!(".TH {binary} 1")) {
        problems.push(format!("title line does not name {binary} 1: {title}"));
    }
    let name_section = section(&normalized, "NAME").join(" ");
    if !name_section.trim_start().starts_with(binary) {
        problems.push(format!("NAME section does not start with {binary}"));
    }
    if page.entries.is_empty() || page.entries.iter().any(|entry| entry.options.is_empty()) {
        problems.push("OPTIONS section has an entry with no option".to_string());
    }
    problems.extend(set_diff(
        "synopsis options",
        &page.synopsis_options,
        &page.options,
    ));
    problems.extend(set_diff("options", &page.options, &source_options(src)));
    let (choices, choice_problems) = source_choices(src);
    problems.extend(choice_problems);
    problems.extend(set_diff("choices", &page.choices, &choices));
    problems.extend(set_diff(
        "synopsis choices",
        &page.synopsis_choices,
        &page.choices,
    ));
    let (exit_codes, exit_problems) = source_exit_codes(src);
    problems.extend(exit_problems);
    if page.exit_codes != exit_codes {
        problems.push(format!(
            "exit codes: page documents {:?}, binary returns {:?}",
            page.exit_codes, exit_codes
        ));
    }
    problems
}

/// The options, choices and exit codes a `--help` usage text
/// names. Only the synopsis lines and the indented option list
/// carry surface; the prose below them does not.
fn usage_problems(usage: &str, page: &ManPage) -> Vec<String> {
    let surface_lines: Vec<&str> = usage
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            line.starts_with("usage:")
                || line.starts_with("opensuse-source-check")
                || line.starts_with("[--")
                || line.starts_with('-')
        })
        .collect();
    let surface = surface_lines.join("\n");
    let mut problems = set_diff("usage options", &page.options, &option_set(&surface));
    problems.extend(set_diff(
        "usage choices",
        &page.choices,
        &choices_in(&surface),
    ));
    let usage_exit_codes: BTreeSet<u8> = usage
        .lines()
        .find(|line| line.starts_with("Exit status:"))
        .map(|line| {
            line.split(|c: char| !c.is_ascii_digit())
                .filter_map(|part| part.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    if usage_exit_codes != page.exit_codes {
        problems.push(format!(
            "usage exit codes {usage_exit_codes:?} differ from the page's {:?}",
            page.exit_codes
        ));
    }
    problems
}

// The binary under test is the subject; no test pins to reach it.
#[allow(clippy::disallowed_methods)]
fn run_check(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_opensuse-source-check"))
        .args(args)
        .output()
        .expect("run opensuse-source-check")
}

// The binary under test is the subject; no test pins to reach it.
#[allow(clippy::disallowed_methods)]
fn run_service(dir: &Path, args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_source_validator"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run source_validator")
}

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Probe every documented option against the built binary: the
/// page must not document an option the binary refuses as
/// unknown, the documented arity must hold, and documented
/// choices must be accepted while undocumented ones are refused.
fn probe_entries(page: &ManPage, run: &dyn Fn(&[&OsStr]) -> Output) {
    for entry in &page.entries {
        for option in &entry.options {
            let out = run(&[OsStr::new(option)]);
            let text = combined(&out);
            assert!(
                !text.contains("unknown option") && !text.contains("Unknown parameter"),
                "{option} is documented but refused as unknown: {text}"
            );
            if entry.value.is_some() {
                assert!(
                    out.status.code() != Some(0) && text.contains("needs"),
                    "{option} is documented with a value but a missing value is not refused: {text}"
                );
            } else {
                assert!(
                    !text.contains("needs"),
                    "{option} is documented without a value but the binary demands one: {text}"
                );
            }
        }
        if let Some(value) = &entry.value {
            let choices = choices_in(value);
            if choices.is_empty() {
                continue;
            }
            // A choice list belongs to the long spelling.
            let option = entry
                .options
                .iter()
                .find(|option| option.starts_with("--"))
                .expect("a choice entry has a long option");
            for choice in &choices {
                let out = run(&[OsStr::new(option), OsStr::new(choice)]);
                let text = combined(&out);
                assert!(
                    !text.contains("must be") && !text.contains("unknown option"),
                    "{option} {choice} is documented but refused: {text}"
                );
            }
            let out = run(&[OsStr::new(option), OsStr::new("not-a-choice")]);
            let text = combined(&out);
            assert!(
                out.status.code() != Some(0) && text.contains(option.as_str()),
                "{option} accepts an undocumented choice: {text}"
            );
        }
    }
}

#[test]
fn check_man_page_matches_the_binary() {
    let problems = man_problems("opensuse-source-check", CHECK_MAN, CHECK_SRC);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let page = parse_man(CHECK_MAN);
    let help = run_check(&[OsStr::new("--help")]);
    assert_eq!(help.status.code(), Some(0));
    let usage = String::from_utf8_lossy(&help.stdout);
    let problems = usage_problems(&usage, &page);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    probe_entries(&page, &run_check);
}

#[test]
fn service_man_page_matches_the_binary() {
    let problems = man_problems("source_validator", SERVICE_MAN, SERVICE_SRC);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let page = parse_man(SERVICE_MAN);
    let tmp = tempfile::tempdir().expect("tempdir");
    probe_entries(&page, &|args| run_service(tmp.path(), args));
}

/// Every way the crate README disagrees with the union of
/// both pages' documented options.
fn readme_problems(readme: &str, documented: &BTreeSet<String>) -> Vec<String> {
    set_diff("README options", documented, &option_set(readme))
}

#[test]
fn readme_names_exactly_the_documented_options() {
    let mut documented = parse_man(CHECK_MAN).options;
    documented.extend(parse_man(SERVICE_MAN).options);
    let problems = readme_problems(README, &documented);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn readme_guard_fails_on_option_gain_and_loss() {
    let documented = fixture_page().options;
    let problems = readme_problems("tool --force --target KIND", &documented);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // The README gains an option no page documents.
    let problems = readme_problems("tool --force --target KIND --bogus", &documented);
    assert!(
        problems.iter().any(|problem| problem.contains("--bogus")),
        "{problems:?}"
    );
    // The README drops an option a page documents.
    let problems = readme_problems("tool --force", &documented);
    assert!(
        problems.iter().any(|problem| problem.contains("--target")),
        "{problems:?}"
    );
}

const FIXTURE_MAN: &str = "\
.TH tool 1 \"\" \"tool\"
.SH NAME
tool \\- does things
.SH SYNOPSIS
.B tool
[\\fB\\-\\-force\\fR]
.SH OPTIONS
.TP
\\fB\\-\\-force\\fR
Force it.
.SH \"EXIT STATUS\"
.TP
.B 0
Clean.
.TP
.B 1
Findings.
";

const FIXTURE_SRC: &str = "\
fn parse(arg: &str) {
    match Some(arg) {
        Some(\"--force\") => {}
        _ => {}
    }
}
fn main() -> ExitCode {
    let _ = ExitCode::from(1);
    ExitCode::SUCCESS
}
";

#[test]
fn guard_accepts_a_matching_page() {
    let problems = man_problems("tool", FIXTURE_MAN, FIXTURE_SRC);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn guard_fails_on_a_documented_option_the_binary_lacks() {
    let man = FIXTURE_MAN
        .replace(
            "[\\fB\\-\\-force\\fR]",
            "[\\fB\\-\\-force\\fR] [\\fB\\-\\-bogus\\fR]",
        )
        .replace(
            "\\fB\\-\\-force\\fR\nForce it.",
            "\\fB\\-\\-force\\fR\nForce it.\n.TP\n\\fB\\-\\-bogus\\fR\nBogus.",
        );
    let problems = man_problems("tool", &man, FIXTURE_SRC);
    assert!(
        problems.iter().any(|problem| problem.contains("--bogus")),
        "{problems:?}"
    );
}

#[test]
fn guard_fails_on_an_accepted_option_the_page_lacks() {
    let src = FIXTURE_SRC.replace(
        "Some(\"--force\") => {}",
        "Some(\"--force\") => {}\n        Some(\"--bogus\") => {}",
    );
    let problems = man_problems("tool", FIXTURE_MAN, &src);
    assert!(
        problems.iter().any(|problem| problem.contains("--bogus")),
        "{problems:?}"
    );
}

#[test]
fn guard_fails_on_synopsis_choice_and_exit_drift() {
    // Synopsis drops the option the OPTIONS section documents.
    let man = FIXTURE_MAN.replace("[\\fB\\-\\-force\\fR]\n", "");
    assert!(!man_problems("tool", &man, FIXTURE_SRC).is_empty());
    // The parser gains a choice the page does not document.
    let src = FIXTURE_SRC.replace(
        "Some(\"--force\") => {}",
        "Some(\"--force\") => {}\n        Some(\"bogus\") => {}",
    );
    assert!(!man_problems("tool", FIXTURE_MAN, &src).is_empty());
    // The binary gains an exit code the page does not document.
    let src = FIXTURE_SRC.replace("ExitCode::from(1)", "ExitCode::from(2)");
    assert!(!man_problems("tool", FIXTURE_MAN, &src).is_empty());
}

#[test]
fn option_tokens_ignore_hyphenated_words() {
    assert_eq!(
        option_tokens("opensuse-source-check [--base DIR] -h|--help pre-submission"),
        ["--base", "-h", "--help"]
    );
}

/// A page documenting `--force` and `--target tumbleweed|release`
/// with exit codes 0 and 1, for the usage and probe pins.
fn fixture_page() -> ManPage {
    ManPage {
        entries: vec![
            Entry {
                options: vec!["--force".to_string()],
                value: None,
            },
            Entry {
                options: vec!["--target".to_string()],
                value: Some("tumbleweed|release".to_string()),
            },
        ],
        options: ["--force", "--target"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        synopsis_options: BTreeSet::new(),
        choices: ["tumbleweed", "release"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        synopsis_choices: BTreeSet::new(),
        exit_codes: [0, 1].into_iter().collect(),
    }
}

#[test]
fn guard_sees_digit_and_uppercase_options() {
    // Accepted but undocumented: each spelling must surface as
    // an option, not slip past or land in the choice set.
    let src = FIXTURE_SRC.replace(
        "Some(\"--force\") => {}",
        "Some(\"--force\") => {}\n        Some(\"--sha256\") => {}\n        Some(\"--Force\") => {}\n        Some(\"-1\") => {}",
    );
    let problems = man_problems("tool", FIXTURE_MAN, &src);
    for option in ["--sha256", "--Force", "-1"] {
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("options:") && problem.contains(option)),
            "{option}: {problems:?}"
        );
    }
    // Documented on both sides, the same spellings match cleanly.
    let man = FIXTURE_MAN
        .replace(
            "[\\fB\\-\\-force\\fR]\n",
            "[\\fB\\-\\-force\\fR] [\\fB\\-\\-sha256\\fR] [\\fB\\-\\-Force\\fR] [\\fB\\-1\\fR]\n",
        )
        .replace(
            "\\fB\\-\\-force\\fR\nForce it.\n",
            "\\fB\\-\\-force\\fR\nForce it.\n.TP\n\\fB\\-\\-sha256\\fR\nDigest.\n.TP\n\\fB\\-\\-Force\\fR\nForce harder.\n.TP\n\\fB\\-1\\fR\nOne.\n",
        );
    let problems = man_problems("tool", &man, &src);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn guard_sees_exit_code_variants_and_plain_choices() {
    // `ExitCode::FAILURE` is code 1, which the fixture page
    // documents alongside 0.
    let src = FIXTURE_SRC.replace("ExitCode::from(1)", "ExitCode::FAILURE");
    let problems = man_problems("tool", FIXTURE_MAN, &src);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A `process::exit` code the page does not document.
    let src = format!("{FIXTURE_SRC}\nfn bail() {{ std::process::exit(2); }}\n");
    let problems = man_problems("tool", FIXTURE_MAN, &src);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("exit codes")),
        "{problems:?}"
    );
    // Shapes the extraction cannot read fail closed, naming the
    // shape, instead of contributing no code.
    for shape in [
        "ExitCode::from(CONST)",
        "ExitCode::from(256)",
        "ExitCode::from(1 + 1)",
        "std::process::exit(CONST)",
    ] {
        let src = FIXTURE_SRC.replace("ExitCode::from(1)", shape);
        let problems = man_problems("tool", FIXTURE_MAN, &src);
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("unrecognised") && problem.contains(shape)),
            "{shape}: {problems:?}"
        );
    }
    // Choices matched as plain literals, in an or-pattern, or
    // by comparison are choices the page must document.
    for extra in ["\"bogus\" => {}", "\"bogus\" | \"other\" => {}"] {
        let src = FIXTURE_SRC.replace(
            "Some(\"--force\") => {}",
            &format!("Some(\"--force\") => {{}}\n        {extra}"),
        );
        let problems = man_problems("tool", FIXTURE_MAN, &src);
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("choices:") && problem.contains("bogus")),
            "{extra}: {problems:?}"
        );
    }
    let src = format!("{FIXTURE_SRC}\nfn pick(value: &str) -> bool {{ value == \"bogus\" }}\n");
    let problems = man_problems("tool", FIXTURE_MAN, &src);
    assert!(
        problems
            .iter()
            .any(|problem| problem.starts_with("choices:") && problem.contains("bogus")),
        "{problems:?}"
    );
}

#[test]
fn guard_sees_guarded_matches_contains_and_bound_choices() {
    // A page documenting `--target bogus|other` (or a single
    // choice, written doubled so the alternation parses) beside
    // the fixture `--force`.
    fn man_documenting(choices: &[&str]) -> String {
        let word = if choices.len() == 1 {
            format!("{0}|{0}", choices[0])
        } else {
            choices.join("|")
        };
        FIXTURE_MAN
            .replace(
                "[\\fB\\-\\-force\\fR]\n",
                &format!("[\\fB\\-\\-force\\fR] [\\fB\\-\\-target\\fR {word}]\n"),
            )
            .replace(
                "\\fB\\-\\-force\\fR\nForce it.\n",
                &format!(
                    "\\fB\\-\\-force\\fR\nForce it.\n.TP\n\\fB\\-\\-target\\fR {word}\nTarget.\n"
                ),
            )
    }
    let base = FIXTURE_SRC.replace(
        "Some(\"--force\") => {}",
        "Some(\"--force\") => {}\n        Some(\"--target\") => {}",
    );
    // Every plausible hand-parser shape that matches a choice:
    // guarded and or-pattern arms, `matches!`, membership arrays,
    // const/static/let-bound choices, tuple and constructor arms,
    // equality methods and a let-pattern. Each shape must fail
    // against the page that documents no choice and pass against
    // the page that documents exactly its choices.
    let shapes: &[(&str, &[&str])] = &[
        (
            r#"fn pick(v: &str, ok: bool) { match v { "bogus" if ok => {} _ => {} } }"#,
            &["bogus"],
        ),
        (
            r#"fn pick(v: &str, ok: bool) { match v { "bogus" | "other" if ok => {} _ => {} } }"#,
            &["bogus", "other"],
        ),
        (
            r#"fn pick(v: &str) -> bool { matches!(v, "bogus" | "other") }"#,
            &["bogus", "other"],
        ),
        (
            r#"fn pick(v: &str, ok: bool) -> bool { matches!(v.as_str(), "bogus" if ok) }"#,
            &["bogus"],
        ),
        (
            r#"fn pick(v: &str) -> bool { ["bogus", "other"].contains(&v) }"#,
            &["bogus", "other"],
        ),
        (
            r#"fn pick(v: &str) -> bool { vec!["bogus", "other",].contains(&v) }"#,
            &["bogus", "other"],
        ),
        (
            r#"fn pick(v: &str) -> bool { ["bogus", "other"].iter().any(|c| *c == v) }"#,
            &["bogus", "other"],
        ),
        (
            "const BOGUS: &str = \"bogus\";\nfn pick(v: &str) { match v { BOGUS => {} _ => {} } }",
            &["bogus"],
        ),
        (
            "static BOGUS: &str = \"bogus\";\nfn pick(v: &str) -> bool { v == BOGUS }",
            &["bogus"],
        ),
        (
            "const CHOICES: &[&str] = &[\"bogus\", \"other\"];\nfn pick(v: &str) -> bool { CHOICES.contains(&v) }",
            &["bogus", "other"],
        ),
        (
            "const OTHER: &str = \"other\";\nfn pick(v: &str, ok: bool) { match v { \"bogus\" | OTHER if ok => {} _ => {} } }",
            &["bogus", "other"],
        ),
        (
            r#"fn pick(v: &str) -> bool { let bogus = "bogus"; v == bogus }"#,
            &["bogus"],
        ),
        (
            r#"fn pick(v: &str) -> bool { let choices = ["bogus", "other"]; choices.contains(&v) }"#,
            &["bogus", "other"],
        ),
        (
            r#"fn pick(v: &str, ok: bool) { match (v, ok) { ("bogus", true) => {} _ => {} } }"#,
            &["bogus"],
        ),
        (
            r#"fn pick(v: Option<&str>) { match v { Some("bogus" | "other") => {} _ => {} } }"#,
            &["bogus", "other"],
        ),
        (
            r#"fn pick(r: Result<&str, ()>) { match r { Ok("bogus") => {} _ => {} } }"#,
            &["bogus"],
        ),
        (
            r#"fn pick(v: &str) -> bool { v.eq("bogus") || "other".eq(v) }"#,
            &["bogus", "other"],
        ),
        (r#"fn pick(v: &str) { if let "bogus" = v {} }"#, &["bogus"]),
    ];
    for (shape, choices) in shapes {
        let src = format!("{base}\n{shape}\n");
        let problems = man_problems("tool", FIXTURE_MAN, &src);
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("choices:") && problem.contains("bogus")),
            "{shape}: {problems:?}"
        );
        let problems = man_problems("tool", &man_documenting(choices), &src);
        assert!(problems.is_empty(), "{shape}: {}", problems.join("\n"));
    }
    // A const-bound choice nothing matches as a choice fails
    // closed naming the binding, documented or not: the page
    // cannot silently describe a surface the parser never
    // accepts, and an undocumented one cannot wait to be wired
    // in unnoticed.
    let src = format!("{base}\nconst BOGUS: &str = \"bogus\";\n");
    for man in [FIXTURE_MAN.to_string(), man_documenting(&["bogus"])] {
        let problems = man_problems("tool", &man, &src);
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("unrecognised") && problem.contains("BOGUS")),
            "{problems:?}"
        );
    }
    // A const choice built by a shape the extraction cannot read
    // is named, never silently missing.
    let src = format!(
        "{base}\nconst BOGUS: &str = concat!(\"bog\", \"us\");\nfn pick(v: &str) -> bool {{ v == BOGUS }}\n"
    );
    let problems = man_problems("tool", &man_documenting(&["bogus"]), &src);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("unrecognised") && problem.contains("BOGUS")),
        "{problems:?}"
    );
    // Prose constants and error literals are not choices: a
    // usage-shaped const and a message literal pass clean.
    let src = format!(
        "{FIXTURE_SRC}\nconst USAGE: &str = \"usage: tool [--force]\";\nfn fail() -> Result<(), String> {{ Err(\"bogus choice\".to_string()) }}\n"
    );
    let problems = man_problems("tool", FIXTURE_MAN, &src);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A literal in an arm body is not the arm's choice, even
    // with a following arm: only the pattern literal counts.
    let src = format!(
        "{base}\nfn pick(v: &str) {{ match v {{ _ => foo(\"bogus\"), \"other\" => {{}} }} }}\n"
    );
    let problems = man_problems("tool", &man_documenting(&["other"]), &src);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // The same for a bracketed arm body: its closing bracket
    // and the arm separator do not make its literal the next
    // arm's pattern.
    let src = format!(
        "{base}\nfn pick(v: &str) {{ match v {{ _ => (\"bogus\", true), \"other\" => {{}} }} }}\n"
    );
    let problems = man_problems("tool", &man_documenting(&["other"]), &src);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A documented choice matched only through a helper call is
    // not extracted, so moving the documented surface there
    // fails as documented-but-not-accepted instead of passing.
    let src = format!("{base}\nfn pick(v: &str) -> bool {{ check(v, \"bogus\") }}\n");
    let problems = man_problems("tool", &man_documenting(&["bogus"]), &src);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("bogus") && problem.contains("not accepted")),
        "{problems:?}"
    );
}

const FIXTURE_USAGE: &str = "usage: tool [--force] [--target tumbleweed|release]
  --force        force it
  --target KIND  tumbleweed or release
Exit status: 0 clean, 1 findings
";

#[test]
fn usage_guard_fails_on_each_drift_direction() {
    let page = fixture_page();
    let problems = usage_problems(FIXTURE_USAGE, &page);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // The usage gains an option the page does not document.
    let usage = FIXTURE_USAGE.replace("[--force]", "[--force] [--bogus]");
    let problems = usage_problems(&usage, &page);
    assert!(
        problems.iter().any(|problem| problem.contains("--bogus")),
        "{problems:?}"
    );
    // The usage drops an option the page documents.
    let usage = FIXTURE_USAGE
        .replace(" [--force]", "")
        .replace("  --force        force it\n", "");
    let problems = usage_problems(&usage, &page);
    assert!(
        problems.iter().any(|problem| problem.contains("--force")),
        "{problems:?}"
    );
    // The usage drops a documented choice, and gains one.
    let usage = FIXTURE_USAGE.replace("tumbleweed|release", "tumbleweed");
    let problems = usage_problems(&usage, &page);
    assert!(
        problems.iter().any(|problem| problem.contains("release")),
        "{problems:?}"
    );
    let usage = FIXTURE_USAGE.replace("tumbleweed|release", "tumbleweed|release|bogus");
    let problems = usage_problems(&usage, &page);
    assert!(
        problems.iter().any(|problem| problem.contains("bogus")),
        "{problems:?}"
    );
    // The usage exit codes drift, and vanish entirely.
    let usage = FIXTURE_USAGE.replace("1 findings", "2 findings");
    assert!(!usage_problems(&usage, &page).is_empty());
    let usage = FIXTURE_USAGE.replace("Exit status: 0 clean, 1 findings\n", "");
    assert!(!usage_problems(&usage, &page).is_empty());
}

#[cfg(unix)]
#[test]
fn probe_entries_refuses_each_drift_shape() {
    use std::os::unix::process::ExitStatusExt;

    fn output(code: i32, text: &str) -> Output {
        Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: text.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }
    // A fake binary matching the fixture page, with one drift
    // shape switched in by `mode`.
    let fake = |mode: &'static str| {
        move |args: &[&OsStr]| -> Output {
            let arg = |index: usize| args.get(index).map(|arg| arg.to_string_lossy());
            match (arg(0).as_deref(), arg(1).as_deref()) {
                (Some("--force"), None) if mode == "unknown" => {
                    output(2, "unknown option: --force")
                }
                (Some("--force"), None) if mode == "arity-flag" => {
                    output(2, "--force needs a value")
                }
                (Some("--force"), None) => output(0, "ok"),
                (Some("--target"), None) if mode == "arity-value" => output(0, "ok"),
                (Some("--target"), None) => output(2, "--target needs a value"),
                (Some("--target"), Some("tumbleweed" | "release")) if mode == "choice-refused" => {
                    output(2, "--target must be tumbleweed or release")
                }
                (Some("--target"), Some("tumbleweed" | "release")) => output(0, "ok"),
                (Some("--target"), Some(_)) if mode == "choice-accepted" => output(0, "ok"),
                (Some("--target"), Some(_)) => output(2, "--target must be tumbleweed or release"),
                _ => output(2, "unknown option"),
            }
        }
    };
    let page = fixture_page();
    probe_entries(&page, &fake("matching"));
    for mode in [
        "unknown",
        "arity-flag",
        "arity-value",
        "choice-refused",
        "choice-accepted",
    ] {
        let runner = fake(mode);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            probe_entries(&page, &runner);
        }));
        assert!(result.is_err(), "probe_entries accepted the {mode} drift");
    }
}
