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
//!   equal the non-option `Some("...")` literals the parser
//!   matches;
//! - the EXIT STATUS codes equal the `ExitCode` values the
//!   binary returns;
//! - for `opensuse-source-check`, the options, choices and exit
//!   codes also equal the ones its `--help` usage text names;
//! - the crate README names exactly the union of both pages'
//!   options;
//! - every documented option is probed against the built
//!   binary: it is not refused as unknown, an option documented
//!   with a value refuses a missing value, and a documented
//!   choice is accepted while an undocumented one is refused.
//!
//! The extraction reads the plausible shapes these files use
//! and fails closed on anything else: a parser rewritten
//! around constants or a derive macro yields no option literals
//! here, the sets stop matching, and the guard must be taught
//! the new shape instead of passing silently.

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
            // Long option: -- followed by lowercase letters and
            // hyphens, not ending in a hyphen.
            let mut end = i + 2;
            while end < chars.len() && (chars[end].is_ascii_lowercase() || chars[end] == '-') {
                end += 1;
            }
            let token: String = chars[i..end].iter().collect();
            let token = token.trim_end_matches('-');
            if token.len() > 2 {
                tokens.push(token.to_string());
            }
            i = end.max(i + 1);
        } else if starts_token
            && chars.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic())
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
            if !part.is_empty() && part.chars().all(|c| c.is_ascii_alphabetic()) {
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

/// The string literals in a binary's source. Escaped quotes do
/// not end a literal; a raw string or a literal spanning shapes
/// this scan does not read yields no match and the comparison
/// fails closed.
fn string_literals(src: &str) -> Vec<String> {
    let chars: Vec<char> = src.chars().collect();
    let mut literals = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '"' {
            i += 1;
            continue;
        }
        let mut literal = String::new();
        i += 1;
        while i < chars.len() && chars[i] != '"' {
            if chars[i] == '\\' && i + 1 < chars.len() {
                literal.push(chars[i + 1]);
                i += 2;
            } else {
                literal.push(chars[i]);
                i += 1;
            }
        }
        i += 1;
        literals.push(literal);
    }
    literals
}

fn is_option_literal(literal: &str) -> bool {
    if let Some(long) = literal.strip_prefix("--") {
        !long.is_empty()
            && !long.ends_with('-')
            && long.chars().all(|c| c.is_ascii_lowercase() || c == '-')
    } else if let Some(short) = literal.strip_prefix('-') {
        short.len() == 1 && short.chars().all(|c| c.is_ascii_alphabetic())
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
        .filter(|literal| is_option_literal(literal))
        .collect()
}

/// The value choices the parser matches: the non-option
/// `Some("...")` literals in its match arms.
fn source_choices(src: &str) -> BTreeSet<String> {
    let mut choices = BTreeSet::new();
    let mut rest = src;
    while let Some(at) = rest.find("Some(\"") {
        rest = &rest[at + "Some(\"".len()..];
        let Some(end) = rest.find('"') else { break };
        let literal = &rest[..end];
        if !is_option_literal(literal) {
            choices.insert(literal.to_string());
        }
        rest = &rest[end..];
    }
    choices
}

/// The exit codes the binary returns.
fn source_exit_codes(src: &str) -> BTreeSet<u8> {
    let mut codes = BTreeSet::new();
    if src.contains("ExitCode::SUCCESS") {
        codes.insert(0);
    }
    let mut rest = src;
    while let Some(at) = rest.find("ExitCode::from(") {
        rest = &rest[at + "ExitCode::from(".len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(code) = digits.parse() {
            codes.insert(code);
        }
    }
    codes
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
    problems.extend(set_diff("choices", &page.choices, &source_choices(src)));
    problems.extend(set_diff(
        "synopsis choices",
        &page.synopsis_choices,
        &page.choices,
    ));
    if page.exit_codes != source_exit_codes(src) {
        problems.push(format!(
            "exit codes: page documents {:?}, binary returns {:?}",
            page.exit_codes,
            source_exit_codes(src)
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

#[test]
fn readme_names_exactly_the_documented_options() {
    let mut documented = parse_man(CHECK_MAN).options;
    documented.extend(parse_man(SERVICE_MAN).options);
    let problems = set_diff("README options", &documented, &option_set(README));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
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
