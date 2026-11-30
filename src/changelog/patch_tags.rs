//! The patch-tag check: a port of the packaging skill's `gate.sh`
//! `tags()` / `verdicts()` plus the `patches.md` hard rule against
//! `%{version}` in a `Patch:` file name, as a commit-time gate over
//! the spec the commit sends.
//!
//! Every `PatchN:` the commit adds or edits carries a `# PATCH-*`
//! comment naming its file, and an UPSTREAM tag cites its reference
//! (a URL, a `gh#owner/repo#N` / `glgo#group/project!N` forge link,
//! a commit hash, or a bug id like `bsc#N`). A patch whose file is
//! unchanged from the base and whose tag the base spec already had
//! right is pre-existing state, not this commit's patch — `gate.sh`
//! prints it as a note, never a refusal — and losing a tag the base
//! had right is itself a change. Unlike `gate.sh`, which keys that
//! state on the file alone, this gate also requires the base spec to
//! reference the file: a `Patch:` line the base never had is new
//! even when its file is already tracked. A new package has no base,
//! so every patch counts as changed. Where `gate.sh` is
//! nondeterministic (the order file names are blanked out of the
//! reference text), this port picks the deterministic order: longest
//! name first.
//!
//! The check is pure over spec text: the commit gate in
//! `working_copy.rs` supplies the index and base contents and the
//! file-sameness test.

use std::collections::{HashMap, HashSet};

/// One patch-tag finding: the spec file, the 1-based line, the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchTagFinding {
    pub file: String,
    pub line: usize,
    pub message: String,
}

/// Check the patch tags in the spec the commit sends, against the
/// base spec (`None` for a new package). `same_file` reports whether
/// a patch file's content is unchanged from the base. Findings are
/// in line order.
pub fn check_patch_tags(
    spec_name: &str,
    new_spec: &str,
    base_spec: Option<&str>,
    same_file: &dyn Fn(&str) -> bool,
) -> Vec<PatchTagFinding> {
    let new_lines: Vec<&str> = new_spec.lines().collect();
    let macros = spec_macros(&new_lines);
    let new_verdicts = verdicts(&new_lines, &macros);
    // Base findings per path, as counts: a new finding for a file
    // whose content is unchanged is pre-existing state — a note in
    // `gate.sh`, never a refusal — while a base finding for that
    // path is still unconsumed. Counts, not sets: a base line
    // tagged right does not excuse a second, untagged line for
    // the same file, and losing a tag the base had right is still
    // a change, because the skip consumes a base finding.
    let mut base_defects: HashMap<String, usize> = match base_spec {
        Some(base) => {
            let base_lines: Vec<&str> = base.lines().collect();
            let base_macros = spec_macros(&base_lines);
            let base_verdicts = verdicts(&base_lines, &base_macros);
            let mut counts = HashMap::new();
            for v in &base_verdicts {
                if v.why.is_some() {
                    *counts.entry(v.path.clone()).or_insert(0) += 1;
                }
            }
            counts
        }
        None => HashMap::new(),
    };
    let mut findings: Vec<PatchTagFinding> = Vec::new();
    for verdict in &new_verdicts {
        if let Some(why) = &verdict.why {
            // Unchanged from the base, with a base finding for it
            // still unconsumed: a note in `gate.sh`, never a refusal.
            if same_file(&verdict.path) && take_one(&mut base_defects, &verdict.path) {
                continue;
            }
            findings.push(PatchTagFinding {
                file: spec_name.to_string(),
                line: verdict.line,
                message: why.clone(),
            });
        }
    }
    findings.extend(check_version_macros(
        spec_name, &new_lines, base_spec, &macros,
    ));
    findings.sort_by_key(|finding| finding.line);
    findings
}

/// `Name:`, `Version:` and plain `%define`/`%global` values, the
/// first of each — `gate.sh`'s `spec_macros()`.
fn spec_macros(lines: &[&str]) -> HashMap<String, String> {
    let mut macros: HashMap<String, String> = HashMap::new();
    for line in lines {
        for key in ["name", "version"] {
            let mut rest = *line;
            // A boundary-safe prefix check: slicing at `key.len()`
            // panics on a non-ASCII-led line, and a spec line is
            // prose as often as a tag.
            let Some(prefix) = rest.get(..key.len()) else {
                continue;
            };
            if !prefix.eq_ignore_ascii_case(key) {
                continue;
            }
            rest = &rest[key.len()..];
            rest = rest.trim_start();
            let Some(value) = rest
                .strip_prefix(':')
                .and_then(|after| after.split_whitespace().next())
            else {
                continue;
            };
            if !value.is_empty() {
                macros
                    .entry(key.to_string())
                    .or_insert_with(|| value.to_string());
            }
        }
        for prefix in ["%define", "%global"] {
            // `gate.sh` requires whitespace after the directive:
            // `%definefoo bar` defines nothing.
            if let Some(rest) = line.strip_prefix(prefix) {
                if !rest.chars().next().is_some_and(|c| c.is_whitespace()) {
                    continue;
                }
                let mut parts = rest.split_whitespace();
                if let (Some(name), Some(value)) = (parts.next(), parts.next()) {
                    if parts.next().is_none() {
                        macros
                            .entry(name.to_string())
                            .or_insert_with(|| value.to_string());
                    }
                }
            }
        }
    }
    macros
}

/// Expand `%{name}`, `%name` and `%{?name}` from `macros`, up to
/// five passes; an unknown macro stays as written — `gate.sh`'s
/// `expand_macros()`.
fn expand_macros(value: &str, macros: &HashMap<String, String>) -> String {
    let mut current = value.to_string();
    for _ in 0..5 {
        let next = expand_macros_once(&current, macros);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn expand_macros_once(value: &str, macros: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(pos) = rest.find('%') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos..];
        if let Some(braced) = rest.strip_prefix("%{") {
            match braced.find('}') {
                Some(end) => {
                    let inner = &braced[..end];
                    let name = inner.strip_prefix('?').unwrap_or(inner);
                    // A braced macro is a plain name: `%{foo %{bar}}`
                    // is not one macro, and the inner `%{bar}` is
                    // still expanded — the way `gate.sh`'s `MACRO`
                    // regex reads it. Anything else leaves the `%`
                    // and lets the scan find the nested macro.
                    if !name.is_empty()
                        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        match macros.get(name) {
                            Some(expanded) => out.push_str(expanded),
                            None => out.push_str(&rest[..end + 3]),
                        }
                        rest = &braced[end + 1..];
                    } else {
                        out.push('%');
                        rest = &rest[1..];
                    }
                }
                None => {
                    out.push('%');
                    rest = &rest[1..];
                }
            }
        } else {
            let after = &rest[1..];
            let name_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if name_len == 0 {
                out.push('%');
                rest = after;
            } else {
                let name = &after[..name_len];
                match macros.get(name) {
                    Some(expanded) => out.push_str(expanded),
                    None => {
                        out.push('%');
                        out.push_str(name);
                    }
                }
                rest = &after[name_len..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// A `SourceN:` / `PatchN:` line: the tag as written and the value's
/// first token. Anchored at the line start, the way `gate.sh`'s
/// `PATCH` regex is `re.match`ed — and the way `parse_spec` reads
/// tags. Case-insensitive; `Patch:` without a number included.
fn parse_tagged_line<'a>(line: &'a str, tag: &str) -> Option<(String, &'a str)> {
    // A boundary-safe prefix check: slicing at `tag.len()` panics on
    // a non-ASCII-led line, and a spec line is prose as often as a tag.
    let prefix = line.get(..tag.len())?;
    if !prefix.eq_ignore_ascii_case(tag) {
        return None;
    }
    let mut rest = &line[tag.len()..];
    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    rest = &rest[digits_len..];
    // `gate.sh`'s `PATCH` regex allows whitespace before the colon.
    let value = rest
        .trim_start()
        .strip_prefix(':')?
        .split_whitespace()
        .next()?;
    if value.is_empty() {
        return None;
    }
    // The tag in its canonical spelling, with its digits — not the
    // line's: a lowercase `patch0:` reads as `Patch0:` in the findings.
    Some((
        format!("{}{}", tag, &line[tag.len()..tag.len() + digits_len]),
        value,
    ))
}

/// The file a `Source:`/`Patch:` value names: the part after `#/`
/// for a URL, else the last path part — `gate.sh`'s `base()`.
fn base_name(value: &str) -> &str {
    match value.rfind("#/") {
        Some(idx) => &value[idx + 2..],
        // `rsplit` yields at least one item for any string.
        None => value
            .rsplit('/')
            .next()
            .expect("rsplit yields at least one item"),
    }
}

/// The path the patch file has in the package: the value as written
/// for a local file — a patch in `patches/` lives there — the base
/// name for a URL, whose downloaded file lands top-level. The
/// file-sameness test needs the repo path, not the base name:
/// `ls-tree` and the index are keyed by full path.
fn repo_path(expanded_value: &str) -> String {
    if expanded_value.contains("://") {
        base_name(expanded_value).to_string()
    } else {
        // Lexical normalization: `patches/./fix.patch`,
        // `patches//fix.patch` and `patches/../fix.patch` are all
        // `patches/fix.patch` — or `fix.patch`, where the `..`
        // cancels the segment. A leading `..` stays: it would
        // escape the package.
        let absolute = expanded_value.starts_with('/');
        let mut parts: Vec<&str> = Vec::new();
        for part in expanded_value.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if matches!(parts.last(), Some(top) if *top != "..") {
                        parts.pop();
                    } else if !absolute {
                        parts.push(part);
                    }
                }
                _ => parts.push(part),
            }
        }
        let joined = parts.join("/");
        if absolute {
            format!("/{joined}")
        } else {
            joined
        }
    }
}

/// A `PATCH-*` tag: `FIX` / `FEATURE` × `UPSTREAM` / `OPENSUSE` /
/// `SLE`, plus `NEEDS-REBASE` for temporarily-disabled patches.
const TAGS: [&str; 7] = [
    "PATCH-FIX-UPSTREAM",
    "PATCH-FIX-OPENSUSE",
    "PATCH-FIX-SLE",
    "PATCH-FEATURE-UPSTREAM",
    "PATCH-FEATURE-OPENSUSE",
    "PATCH-FEATURE-SLE",
    "PATCH-NEEDS-REBASE",
];

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The first `PATCH-*` tag in the line, if any: the tag text and
/// whether it is an UPSTREAM tag. A tag must end on a word boundary,
/// the way `gate.sh`'s `TAG` regex requires `\b` after it.
fn find_tag(line: &str) -> Option<(&'static str, bool)> {
    for (i, _) in line.match_indices("PATCH-") {
        for tag in TAGS {
            if line[i..].starts_with(tag) {
                let after = i + tag.len();
                let bounded = match line[after..].chars().next() {
                    None => true,
                    Some(c) => !is_word_char(c),
                };
                if bounded {
                    return Some((tag, tag.contains("UPSTREAM")));
                }
            }
        }
    }
    None
}

/// Whether `name` occurs in `text` as a whole token: not part of a
/// longer name, not `name.orig` — `gate.sh`'s `named()`
/// (`(?<![\w.+-])NAME(?![\w+-]|\.\w)`).
fn contains_whole_token(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    for (i, _) in text.match_indices(name) {
        let before_ok = match text[..i].chars().next_back() {
            None => true,
            Some(c) => !(is_word_char(c) || c == '.' || c == '+' || c == '-'),
        };
        if !before_ok {
            continue;
        }
        let after = &text[i + name.len()..];
        let mut chars = after.chars();
        let after_ok = match chars.next() {
            None => true,
            Some(c) => {
                if is_word_char(c) || c == '+' || c == '-' {
                    false
                } else if c == '.' {
                    // A `.` followed by a word char extends the name
                    // (`fix.patch.orig`); a bare `.` does not.
                    !chars.next().map(is_word_char).unwrap_or(false)
                } else {
                    true
                }
            }
        };
        if after_ok {
            return true;
        }
    }
    false
}

/// Whether `text` cites a reference: a URL, a `gh#owner/repo#N` /
/// `glgo#group/project!N` forge link, a bug id (`bsc#N`, `fdo#N`),
/// or a commit hash — `gate.sh`'s `REF` plus `HEX`.
fn has_reference(text: &str) -> bool {
    has_url_reference(text) || has_forge_or_bug_reference(text) || has_hex_reference(text)
}

/// A URL reference: `http://` / `https://` plus a non-whitespace
/// character — `gate.sh`'s `REF`, case-insensitive.
fn has_url_reference(text: &str) -> bool {
    let lower = text.to_lowercase();
    for prefix in ["http://", "https://"] {
        for (i, _) in lower.match_indices(prefix) {
            let after = &lower[i + prefix.len()..];
            if let Some(c) = after.chars().next() {
                if !c.is_whitespace() {
                    return true;
                }
            }
        }
    }
    false
}

/// A forge link (`gh#owner/repo#N`, `glgo#group/project!N`) or a bug
/// id (`bsc#N`, `fdo#N`, `GCC#N`): a word starting with a letter,
/// then `#` or `!` and digits, with at least one `/` segment for
/// the forge form — `gate.sh`'s `REF`, case-insensitive.
fn has_forge_or_bug_reference(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_alphabetic() && (i == 0 || !is_word_char(chars[i - 1])) {
            // Forge link: [a-z][\w-]*#(?:[\w.-]+/)+[\w.-]+[#!]\d+
            let mut j = i + 1;
            while j < chars.len() && (is_word_char(chars[j]) || chars[j] == '-') {
                j += 1;
            }
            if j < chars.len() && chars[j] == '#' {
                let mut k = j + 1;
                let mut segments = 0;
                // The start of the final segment: the iteration that
                // breaks the loop is the one that scanned it, so its
                // start is the segment's start — `k` by then is the
                // delimiter after it.
                let mut final_start = k;
                while k < chars.len() {
                    let start = k;
                    while k < chars.len()
                        && (is_word_char(chars[k]) || chars[k] == '.' || chars[k] == '-')
                    {
                        k += 1;
                    }
                    if k == start || k >= chars.len() || chars[k] != '/' {
                        final_start = start;
                        break;
                    }
                    segments += 1;
                    k += 1;
                }
                if segments > 0 {
                    let end = k;
                    if end > final_start
                        && end < chars.len()
                        && (chars[end] == '#' || chars[end] == '!')
                    {
                        let mut d = end + 1;
                        while d < chars.len() && chars[d].is_ascii_digit() {
                            d += 1;
                        }
                        if d > end + 1 {
                            return true;
                        }
                    }
                }
            }
            // Bug id: [a-z][a-z0-9]*[#!]\d+
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_ascii_alphanumeric() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '#' || chars[j] == '!') {
                let mut d = j + 1;
                while d < chars.len() && chars[d].is_ascii_digit() {
                    d += 1;
                }
                if d > j + 1 {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// A commit hash: a 7–40 lowercase-hex run on word boundaries,
/// holding both a digit and an `a`–`f` letter — `gate.sh`'s `HEX`
/// as used by `cited()` (a pure-digit run is a bug number, not a
/// hash; a hash-like file name is blanked out before this runs).
fn has_hex_reference(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_ascii_hexdigit() || chars[i].is_ascii_uppercase() {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && chars[i].is_ascii_hexdigit() && !chars[i].is_ascii_uppercase() {
            i += 1;
        }
        let run = &chars[start..i];
        let bounded_before = start == 0 || !is_word_char(chars[start - 1]);
        let bounded_after = i >= chars.len() || !is_word_char(chars[i]);
        if bounded_before
            && bounded_after
            && (7..=40).contains(&run.len())
            && run.iter().any(|c| c.is_ascii_digit())
            && run
                .iter()
                .any(|c| c.is_ascii_hexdigit() && !c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Whether the reference text cites a reference, with the file names
/// first blanked out so a hash-like file name is no reference —
/// `gate.sh`'s `cited()`. The text is the tag line down, plus the
/// `Patch:` value.
fn cites_reference(lines: &[&str], names: &HashSet<String>) -> bool {
    let mut text = lines.join("\n");
    let mut ordered: Vec<&String> = names.iter().collect();
    ordered.sort_by_key(|name| std::cmp::Reverse(name.len()));
    for name in ordered {
        text = text.replace(name.as_str(), " ");
    }
    has_reference(&text)
}

/// Whether the stripped line is a conditional around a `Patch:` line:
/// an `%if` / `%else` / `%elif` / `%endif` between the patch and its
/// comment — `gate.sh`'s `verdicts()` skip.
fn is_conditional_line(line: &str) -> bool {
    let stripped = line.trim();
    stripped.starts_with("%if")
        || stripped.starts_with("%else")
        || stripped.starts_with("%elif")
        || stripped.starts_with("%endif")
}

/// One `Patch:` line's verdict: its 1-based line, the path the file
/// it names has in the package (the value as written for a local
/// file, the base name for a URL), and what is wrong with its tag, if
/// anything. The file's base name lives in the message, not here.
struct PatchVerdict {
    line: usize,
    path: String,
    why: Option<String>,
}

/// The `gate.sh` `verdicts()` port: one verdict per `Patch:` line.
/// When several tags name the file, the last one decides, and the
/// reference is that tag's — from its line down, plus the `Patch:`
/// value — the way `gate.sh` reads it.
fn verdicts(lines: &[&str], macros: &HashMap<String, String>) -> Vec<PatchVerdict> {
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some((_, value)) = parse_tagged_line(line, "Patch") else {
            continue;
        };
        let expanded = expand_macros(value, macros);
        let file = base_name(&expanded).to_string();
        let path = repo_path(&expanded);
        let mut names: HashSet<String> = HashSet::new();
        names.insert(base_name(value).to_string());
        names.insert(file.clone());
        // The comment block directly above, skipping a conditional
        // around the `Patch:` line.
        let mut j = i as isize - 1;
        while j >= 0 && is_conditional_line(lines[j as usize]) {
            j -= 1;
        }
        let mut block: Vec<&str> = Vec::new();
        while j >= 0 && lines[j as usize].trim_start().starts_with('#') {
            block.insert(0, lines[j as usize]);
            j -= 1;
        }
        let tagged: Vec<usize> = block
            .iter()
            .enumerate()
            .filter_map(|(k, text)| find_tag(text).map(|_| k))
            .collect();
        let naming: Vec<usize> = tagged
            .iter()
            .copied()
            .filter(|&k| names.iter().any(|n| contains_whole_token(block[k], n)))
            .collect();
        let why = if tagged.is_empty() {
            Some(format!("{file} has no PATCH-* tag in the comment above it"))
        } else if naming.is_empty() {
            Some(format!("the PATCH-* tag above {file} does not name it"))
        } else {
            let last = naming[naming.len() - 1];
            let (_, is_upstream) = find_tag(block[last]).expect("naming index came from find_tag");
            if is_upstream {
                let mut cited_lines: Vec<&str> = block[last..].to_vec();
                cited_lines.push(value);
                if !cites_reference(&cited_lines, &names) {
                    Some(format!(
                        "the PATCH-*-UPSTREAM tag of {file} cites no reference (URL, gh#owner/repo#N, commit, bug id like bsc#N)"
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        };
        out.push(PatchVerdict {
            line: i + 1,
            path,
            why,
        });
    }
    out
}

/// Whether `name` carries a version macro: `%version`,
/// `%{version}`, `%{?version}`, `%{version:-...}`,
/// `%{?myver:%{version}}` — every spelling that expands to the
/// version and so renames the file on a bump.
/// `%{versioned}` is another macro, not this one.
fn has_version_macro(name: &str) -> bool {
    let chars: Vec<char> = name.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '%' {
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'{') {
            // No closing brace: the `%` is literal text, not a
            // macro — keep scanning, a `%version` may follow.
            let Some(end) = chars[i + 2..].iter().position(|&c| c == '}') else {
                i += 1;
                continue;
            };
            let inner: String = chars[i + 2..i + 2 + end].iter().collect();
            let inner = inner.strip_prefix('?').unwrap_or(&inner);
            let word_len = inner
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if &inner[..word_len] == "version" {
                return true;
            }
            // A plain name (`%{myver}`) holds nothing nested, so
            // the whole brace is skipped. Anything else
            // (`%{?myver:%{version}}`, `%{myver:-%{version}}`)
            // may hide a nested macro: step past the `%` only, so
            // the scan continues inside the brace — the same shape
            // as `expand_macros_once`, which expands plain names
            // only and lets the scan find a nested macro.
            if word_len == inner.len() {
                i += end + 3;
            } else {
                i += 1;
            }
        } else {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            if j > i + 1 && chars[i + 1..j].iter().collect::<String>() == "version" {
                return true;
            }
            i = if j > i + 1 { j } else { i + 1 };
        }
    }
    false
}

/// Take one occurrence of `key` from a count map: true when one was
/// there. A duplicate line is a new line, not an unchanged one.
fn take_one(counts: &mut HashMap<String, usize>, key: &str) -> bool {
    match counts.get_mut(key) {
        Some(count) if *count > 0 => {
            *count -= 1;
            true
        }
        _ => false,
    }
}

/// `%{version}` in a `Patch:` file name is a defect: the file is
/// silently renamed on every bump (`patches.md` hard rule; the zoo
/// case renamed a patch three times on a patchlevel bump). Sources
/// are out of this rule: `%{version}` in a source URL is the
/// standard convention, and a tarball is new content on every bump,
/// so the rename harm does not apply. Every spelling counts —
/// `%version`, `%{?version}`, `%{version:-...}`, and `%{myver}`
/// where `%define myver %{version}` — the check expands every macro
/// but `version` itself and reads what is left. Refused when the
/// line is one the commit adds or edits: the line is new to the
/// spec, or the file it names is not the one the base names — a
/// `Version:` bump renames a `%{version}` file, so that counts as
/// edited too. A line the commit does not touch is pre-existing
/// state; a patch whose content alone changed is not the line's
/// change.
fn check_version_macros(
    spec_name: &str,
    new_lines: &[&str],
    base_spec: Option<&str>,
    macros: &HashMap<String, String>,
) -> Vec<PatchTagFinding> {
    // Counts, not sets: a newly added duplicate line whose identical
    // text already exists in the base is new, not unchanged.
    let mut base_line_counts: HashMap<String, usize> = HashMap::new();
    let mut base_name_counts: HashMap<String, usize> = HashMap::new();
    if let Some(base) = base_spec {
        for line in base.lines() {
            *base_line_counts.entry(line.trim().to_string()).or_insert(0) += 1;
        }
        let base_ls: Vec<&str> = base.lines().collect();
        let base_macros = spec_macros(&base_ls);
        for line in &base_ls {
            if let Some((_, value)) = parse_tagged_line(line, "Patch") {
                let expanded = base_name(&expand_macros(value, &base_macros)).to_string();
                *base_name_counts.entry(expanded).or_insert(0) += 1;
            }
        }
    }
    // The version macro as written, and through indirection: expand
    // every macro but `version` itself, so `%{myver}` where
    // `%define myver %{version}` still reads as a version name.
    let mut macros_without_version = macros.clone();
    macros_without_version.remove("version");
    let mut findings = Vec::new();
    for (i, line) in new_lines.iter().enumerate() {
        let parsed = parse_tagged_line(line, "Patch");
        let Some((tag, value)) = parsed else {
            continue;
        };
        let expanded = expand_macros(value, &macros_without_version);
        if !has_version_macro(base_name(&expanded)) {
            continue;
        }
        let expanded_name = base_name(&expand_macros(value, macros)).to_string();
        let line_unchanged = take_one(&mut base_line_counts, line.trim());
        let name_unchanged = take_one(&mut base_name_counts, &expanded_name);
        if line_unchanged && name_unchanged {
            continue;
        }
        findings.push(PatchTagFinding {
            file: spec_name.to_string(),
            line: i + 1,
            message: format!(
                "{tag}: file name contains %{{version}}: spell the current filename literally"
            ),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(new_spec: &str, base_spec: Option<&str>) -> Vec<PatchTagFinding> {
        check_patch_tags("foo.spec", new_spec, base_spec, &|_| false)
    }

    fn check_same(new_spec: &str, base_spec: Option<&str>) -> Vec<PatchTagFinding> {
        check_patch_tags("foo.spec", new_spec, base_spec, &|_| true)
    }

    const HEADER: &str = "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        foo-2.0.tar.gz\n";

    fn spec_with_patch(comment: &str, patch: &str) -> String {
        format!("{HEADER}{comment}Patch0:         {patch}\n%changelog\n")
    }

    #[test]
    fn tagged_upstream_patch_with_url_passes() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch https://example.com/upstream/pull/1 -- crash on empty input\n",
            "fix-crash.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn untagged_added_patch_is_refused() {
        let spec = spec_with_patch("", "fix-crash.patch");
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 5);
        assert_eq!(
            findings[0].message,
            "fix-crash.patch has no PATCH-* tag in the comment above it"
        );
    }

    #[test]
    fn tag_not_naming_the_file_is_refused() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM other.patch https://example.com/upstream/pull/1 -- crash\n",
            "fix-crash.patch",
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "the PATCH-* tag above fix-crash.patch does not name it"
        );
    }

    #[test]
    fn tag_naming_a_longer_file_does_not_count() {
        // `fix-crash.patch` inside `notfix-crash.patch` is not a
        // whole token: the tag does not name the patch.
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM notfix-crash.patch https://example.com/upstream/pull/1 -- crash\n",
            "fix-crash.patch",
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "the PATCH-* tag above fix-crash.patch does not name it"
        );
    }

    #[test]
    fn tag_with_a_longer_category_is_not_a_tag() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAMX fix-crash.patch https://example.com/upstream/pull/1 -- crash\n",
            "fix-crash.patch",
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "fix-crash.patch has no PATCH-* tag in the comment above it"
        );
    }

    #[test]
    fn upstream_tag_without_a_reference_is_refused() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch -- crash on empty input\n",
            "fix-crash.patch",
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "the PATCH-*-UPSTREAM tag of fix-crash.patch cites no reference (URL, gh#owner/repo#N, commit, bug id like bsc#N)"
        );
    }

    #[test]
    fn upstream_tag_with_bug_id_passes() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch bsc#1234567 -- crash on empty input\n",
            "fix-crash.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn upstream_tag_with_forge_link_passes() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch gh#owner/repo#42 -- crash on empty input\n",
            "fix-crash.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn upstream_tag_with_commit_hash_passes() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch abcdef1 -- crash on empty input\n",
            "fix-crash.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn opensuse_tag_needs_no_reference() {
        let spec = spec_with_patch(
            "# PATCH-FIX-OPENSUSE fix-crash.patch -- openSUSE-only workaround\n",
            "fix-crash.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn needs_rebase_tag_needs_no_reference() {
        let spec = spec_with_patch(
            "# PATCH-NEEDS-REBASE fix-crash.patch -- disabled until the rebase lands\n",
            "fix-crash.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn unchanged_untagged_patch_is_pre_existing_state() {
        let spec = spec_with_patch("", "fix-crash.patch");
        assert!(check_same(&spec, Some(&spec)).is_empty());
    }

    #[test]
    fn duplicated_patch_line_with_one_tagged_right_is_pre_existing_state() {
        // A duplicated `Patch:` line is itself malformed, but a
        // commit that changes nothing must not be refused for it:
        // the untagged line's finding is pre-existing state, and
        // the tagged line's tag is not lost.
        let spec = format!(
            "{HEADER}# PATCH-FIX-UPSTREAM fix-crash.patch https://example.com/upstream/pull/1 -- crash\nPatch0:         fix-crash.patch\nPatch1:         fix-crash.patch\n%changelog\n"
        );
        assert!(check_same(&spec, Some(&spec)).is_empty());
    }

    #[test]
    fn losing_a_tag_the_base_had_right_is_a_change() {
        let tagged = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch https://example.com/upstream/pull/1 -- crash\n",
            "fix-crash.patch",
        );
        let untagged = spec_with_patch("", "fix-crash.patch");
        let findings = check_same(&untagged, Some(&tagged));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "fix-crash.patch has no PATCH-* tag in the comment above it"
        );
    }

    #[test]
    fn comment_above_a_conditional_counts() {
        let spec = format!(
            "{HEADER}# PATCH-FIX-UPSTREAM fix-crash.patch https://example.com/upstream/pull/1 -- crash\n%if %{{with_foo}}\nPatch0:         fix-crash.patch\n%endif\n%changelog\n"
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn url_patch_value_names_the_file_after_the_fragment() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "https://example.com/foo-fix.patch#/foo-fix.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn macro_expanded_name_is_what_the_tag_must_name() {
        let spec = format!(
            "{HEADER}# PATCH-FIX-UPSTREAM foo-fix.patch https://example.com/upstream/pull/1 -- fix\nPatch0:         %{{name}}-fix.patch\n%changelog\n"
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn version_macro_in_a_patch_name_is_refused() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "foo-%{version}-fix.patch",
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 6);
        assert_eq!(
            findings[0].message,
            "Patch0: file name contains %{version}: spell the current filename literally"
        );
    }

    #[test]
    fn version_macro_in_a_source_name_is_allowed() {
        // Sources are out of the version rule: `%{version}` in a
        // source URL is the standard convention, and a tarball is
        // new content on every bump.
        let spec = format!(
            "{HEADER}Source0:        foo-%{{version}}.tar.gz\n# PATCH-FIX-UPSTREAM fix-crash.patch https://example.com/upstream/pull/1 -- crash\nPatch0:         fix-crash.patch\n%changelog\n"
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn literal_patch_name_passes_the_version_check() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "foo-2.0-fix.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn pre_existing_version_macro_is_not_refused() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "foo-%{version}-fix.patch",
        );
        assert!(check_same(&spec, Some(&spec)).is_empty());
    }

    #[test]
    fn version_bump_renames_a_version_macro_file() {
        // The `Patch0:` line is untouched, but `Version:` moved, so
        // the file the line names is no longer the base's file: the
        // rename the hard rule warns about is this commit's change.
        // The tag names the file as the `Patch:` line spells it, so
        // the tag check passes and only the version rule fires.
        let base = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-%{version}-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "foo-%{version}-fix.patch",
        );
        let bumped = base.replacen("Version:        2.0", "Version:        2.1", 1);
        let findings = check_patch_tags("foo.spec", &bumped, Some(&base), &|_| true);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "Patch0: file name contains %{version}: spell the current filename literally"
        );
    }

    #[test]
    fn findings_come_back_in_line_order() {
        let spec = format!(
            "{HEADER}Patch0:         fix-crash.patch\n# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\nPatch1:         foo-%{{version}}-fix.patch\n%changelog\n"
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].line < findings[1].line);
        assert_eq!(findings[0].line, 5);
        assert_eq!(findings[1].line, 7);
    }

    #[test]
    fn non_ascii_led_lines_do_not_panic() {
        // A prose line starting with two CJK characters: slicing at
        // a fixed ASCII length panics on it. The tagged patch passes
        // and the line numbers stay right.
        let spec = format!(
            "{HEADER}%description\n\u{65e5}\u{672c}\u{8a9e} description\n# PATCH-FIX-UPSTREAM fix-crash.patch https://example.com/upstream/pull/1 -- crash\nPatch0:         fix-crash.patch\n%changelog\n"
        );
        assert!(check(&spec, None).is_empty());
        let untagged = spec.replace(
            "# PATCH-FIX-UPSTREAM fix-crash.patch https://example.com/upstream/pull/1 -- crash\n",
            "",
        );
        let findings = check(&untagged, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 7);
    }

    #[test]
    fn added_patch_line_for_an_already_tracked_file_is_refused() {
        // The base never referenced the file, so the Patch line is
        // new even though the file itself is already tracked.
        let base = HEADER.to_string() + "%changelog\n";
        let staged = spec_with_patch("", "fix-crash.patch");
        let findings = check_same(&staged, Some(&base));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "fix-crash.patch has no PATCH-* tag in the comment above it"
        );
    }

    #[test]
    fn version_macro_unbraced_and_conditional_forms_are_refused() {
        for value in [
            "foo-%version-fix.patch",
            "foo-%{?version}-fix.patch",
            "foo-%{version:-1.0}-fix.patch",
            "foo-%{?myver:%{version}}-fix.patch",
        ] {
            // The tag names the file as the `Patch:` line spells it:
            // the `%{version:-...}` spelling is not expanded by the
            // macro expander, so a tag naming the expanded file
            // would fail the tag check instead.
            let comment = format!(
                "# PATCH-FIX-UPSTREAM {value} https://example.com/upstream/pull/1 -- fix\n"
            );
            let spec = spec_with_patch(&comment, value);
            let findings = check(&spec, None);
            assert_eq!(findings.len(), 1, "value {value}");
            assert_eq!(
                findings[0].message,
                "Patch0: file name contains %{version}: spell the current filename literally",
                "value {value}"
            );
        }
    }

    #[test]
    fn version_macro_through_a_define_is_refused() {
        let spec = format!(
            "{HEADER}%define myver %{{version}}\n# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\nPatch0:         foo-%{{myver}}-fix.patch\n%changelog\n"
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "Patch0: file name contains %{version}: spell the current filename literally"
        );
    }

    #[test]
    fn version_like_macro_name_is_not_a_version_macro() {
        let spec = format!(
            "{HEADER}%define versioned 2.0\n# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\nPatch0:         foo-%{{versioned}}-fix.patch\n%changelog\n"
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn patch_content_only_change_is_not_a_version_change() {
        // The version rule is about the line: it does not consult
        // file sameness at all (`check` stubs it false). The
        // changed-bytes case is pinned at gate level.
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "foo-%{version}-fix.patch",
        );
        assert!(check(&spec, Some(&spec)).is_empty());
    }

    #[test]
    fn duplicate_version_patch_line_is_new() {
        // The added line is a verbatim copy of the base's line: a
        // set-based comparison would call it unchanged, the count
        // comparison does not.
        let base = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "foo-%{version}-fix.patch",
        );
        let staged = base.replace(
            "%changelog\n",
            "# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\nPatch0:         foo-%{version}-fix.patch\n%changelog\n",
        );
        let findings = check(&staged, Some(&base));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 8);
    }

    #[test]
    fn hex_named_patch_file_is_not_its_own_reference() {
        // The file name is blanked out of the reference text, so a
        // hash-like file name cannot cite itself.
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM abcdef1.patch -- fix\n",
            "abcdef1.patch",
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "the PATCH-*-UPSTREAM tag of abcdef1.patch cites no reference (URL, gh#owner/repo#N, commit, bug id like bsc#N)"
        );
    }

    #[test]
    fn multi_tag_last_naming_tag_decides() {
        // An UPSTREAM tag without a reference above an OPENSUSE tag
        // passes: the last naming tag decides, the way `gate.sh`
        // reads it. The opposite order is refused.
        let passing = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch -- crash\n# PATCH-FIX-OPENSUSE fix-crash.patch -- openSUSE-only\n",
            "fix-crash.patch",
        );
        assert!(check(&passing, None).is_empty());
        let refusing = spec_with_patch(
            "# PATCH-FIX-OPENSUSE fix-crash.patch -- openSUSE-only\n# PATCH-FIX-UPSTREAM fix-crash.patch -- crash\n",
            "fix-crash.patch",
        );
        let findings = check(&refusing, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "the PATCH-*-UPSTREAM tag of fix-crash.patch cites no reference (URL, gh#owner/repo#N, commit, bug id like bsc#N)"
        );
    }

    #[test]
    fn after_boundary_naming_does_not_count() {
        // `fix-crash.patch.orig` and `fix-crash.patch2` are longer
        // names, not this file: the tag does not name it.
        for name in ["fix-crash.patch.orig", "fix-crash.patch2"] {
            let spec = spec_with_patch(
                &format!(
                    "# PATCH-FIX-UPSTREAM {name} https://example.com/upstream/pull/1 -- crash\n"
                ),
                "fix-crash.patch",
            );
            let findings = check(&spec, None);
            assert_eq!(findings.len(), 1, "name {name}");
            assert_eq!(
                findings[0].message, "the PATCH-* tag above fix-crash.patch does not name it",
                "name {name}"
            );
        }
    }

    #[test]
    fn feature_and_sle_tags_pass() {
        let feature = spec_with_patch(
            "# PATCH-FEATURE-UPSTREAM fix-crash.patch https://example.com/upstream/pull/1 -- feature\n",
            "fix-crash.patch",
        );
        assert!(check(&feature, None).is_empty());
        let sle = spec_with_patch(
            "# PATCH-FIX-SLE fix-crash.patch -- SLE-only workaround\n",
            "fix-crash.patch",
        );
        assert!(check(&sle, None).is_empty());
    }

    #[test]
    fn patch_line_with_space_before_the_colon_is_checked() {
        let spec = format!("{HEADER}Patch0 :         fix-crash.patch\n%changelog\n");
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 5);
    }

    #[test]
    fn define_without_whitespace_defines_nothing() {
        assert_eq!(spec_macros(&["%definefoo bar"]).get("foo"), None);
        assert_eq!(
            spec_macros(&["%define foo bar"]).get("foo"),
            Some(&"bar".to_string())
        );
    }

    #[test]
    fn unclosed_brace_does_not_mask_a_later_version_macro() {
        // The tag names the file as the `Patch:` line spells it, so
        // only the version rule fires.
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-%{unclosed-%version-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "foo-%{unclosed-%version-fix.patch",
        );
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "Patch0: file name contains %{version}: spell the current filename literally"
        );
    }

    #[test]
    fn added_subdir_patch_line_for_a_tracked_basename_is_refused() {
        // The base references top-level `fix.patch` only; the new
        // subdir line is a new line even though a same-basename file
        // is already tracked.
        let base = format!("{HEADER}Patch0:         fix.patch\n%changelog\n");
        let staged = format!(
            "{HEADER}Patch0:         fix.patch\nPatch1:         patches/fix.patch\n%changelog\n"
        );
        let findings = check_same(&staged, Some(&base));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 6);
    }

    #[test]
    fn changed_patch_content_refuses_an_untagged_patch() {
        // The spec is identical to the base, but the patch file
        // changed: the pre-existing excuse needs the file unchanged.
        // `check` stubs sameness false, so this is the deciding test.
        let spec = spec_with_patch("", "fix-crash.patch");
        let findings = check(&spec, Some(&spec));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "fix-crash.patch has no PATCH-* tag in the comment above it"
        );
    }

    #[test]
    fn uppercase_scheme_url_passes() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch HTTPS://example.com/upstream/pull/1 -- crash\n",
            "fix-crash.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn lowercase_patch_tag_reads_canonical_in_messages() {
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM foo-2.0-fix.patch https://example.com/upstream/pull/1 -- fix\n",
            "foo-%{version}-fix.patch",
        );
        let spec = spec.replace("Patch0:", "patch0:");
        let findings = check(&spec, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].message,
            "Patch0: file name contains %{version}: spell the current filename literally"
        );
    }

    #[test]
    fn nested_macro_inside_braces_expands_the_inner_one() {
        let mut macros = HashMap::new();
        macros.insert("bar".to_string(), "2.0".to_string());
        assert_eq!(expand_macros("%{foo %{bar}}", &macros), "%{foo 2.0}");
    }

    #[test]
    fn upstream_tag_with_forge_link_underscore_final_segment_passes() {
        // The final segment holds an underscore: the bug-id fallback
        // cannot match it, so this exercises the forge branch itself.
        let spec = spec_with_patch(
            "# PATCH-FIX-UPSTREAM fix-crash.patch gh#owner/my_repo#42 -- crash\n",
            "fix-crash.patch",
        );
        assert!(check(&spec, None).is_empty());
    }

    #[test]
    fn upstream_tag_with_forge_link_digit_final_segment_passes() {
        for reference in [
            "gh#owner/2repo#42",
            "glgo#group/my_proj!99",
            "gh#owner/123#42",
        ] {
            let spec = spec_with_patch(
                &format!("# PATCH-FIX-UPSTREAM fix-crash.patch {reference} -- crash\n"),
                "fix-crash.patch",
            );
            assert!(check(&spec, None).is_empty(), "reference {reference}");
        }
    }

    #[test]
    fn repo_path_normalizes_redundant_segments() {
        assert_eq!(repo_path("patches/./fix.patch"), "patches/fix.patch");
        assert_eq!(repo_path("patches//fix.patch"), "patches/fix.patch");
        assert_eq!(repo_path("patches/../fix.patch"), "fix.patch");
        assert_eq!(repo_path("./fix.patch"), "fix.patch");
        assert_eq!(repo_path("fix.patch"), "fix.patch");
        assert_eq!(repo_path("../fix.patch"), "../fix.patch");
        assert_eq!(repo_path("../../fix.patch"), "../../fix.patch");
        assert_eq!(repo_path("/patches/../fix.patch"), "/fix.patch");
        assert_eq!(
            repo_path("https://example.com/x/y.patch#/y.patch"),
            "y.patch"
        );
    }

    #[test]
    fn subdir_patch_path_is_what_same_file_is_asked() {
        // The sameness test is asked with the repo path, not the
        // base name: a top-level lookup never matches a patch in
        // `patches/`.
        let spec = format!("{HEADER}Patch0:         patches/fix-crash.patch\n%changelog\n");
        let findings = check_patch_tags("foo.spec", &spec, Some(&spec), &|path| {
            path == "patches/fix-crash.patch"
        });
        assert!(findings.is_empty());
        let findings = check_patch_tags("foo.spec", &spec, Some(&spec), &|path| {
            path == "fix-crash.patch"
        });
        assert_eq!(findings.len(), 1);
    }
}
