//! Shared helpers for the architecture pin tests: the file
//! scan (string and comment stripping, tokenising, logical lines
//! and test module ranges) and the import predicates the pins run
//! over it. The architecture pins — the `changelog` and `gitea`
//! pins in `obs`, and the CLI pin in the tests below — share this
//! one implementation instead of each keeping a private copy.

use std::fs;
use std::path::{Path, PathBuf};

pub fn collect_rs_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("obs dir reads") {
        let path = entry.expect("obs dir entry reads").path();
        if path.is_dir() {
            collect_rs_files(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

/// The (start, end) line ranges of the `#[cfg(test)]` modules
/// in a file, 0-based and inclusive: a `mod` opened under a
/// `#[cfg(test)]` attribute runs to its closing brace. The
/// attribute applies to the first item after it, however many
/// attributes or doc lines sit between them; an item that is
/// not a module ends the search, so a later module stays
/// outside the range.
pub fn test_module_ranges(text: &str) -> Vec<(usize, usize)> {
    let stripped = strip_text(text);
    let lines: Vec<&str> = stripped.lines().collect();
    let mut ranges = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        if lines[index].contains("#[cfg(test)]")
            && let Some(item) = attribute_item_line(&lines, index)
        {
            if let Some((_, brace)) = module_declaration(&lines, item) {
                match brace {
                    Some(brace_line) => {
                        let mut depth = 0i32;
                        let mut k = brace_line;
                        let mut closed = false;
                        while k < lines.len() {
                            depth += lines[k].matches('{').count() as i32;
                            depth -= lines[k].matches('}').count() as i32;
                            if depth == 0 {
                                ranges.push((item, k));
                                closed = true;
                                break;
                            }
                            k += 1;
                        }
                        if !closed {
                            ranges.push((item, lines.len().saturating_sub(1)));
                        }
                        index = k + 1;
                        continue;
                    }
                    None => {
                        ranges.push((item, item));
                        index = item + 1;
                        continue;
                    }
                }
            }
            index = item + 1;
            continue;
        }
        index += 1;
    }
    ranges
}

/// The line of the first item after the `#[cfg(test)]`
/// attribute at `attr`: blank lines, further attributes and
/// doc lines do not count, so the item is the first line
/// holding anything else. `None` when no item follows.
fn attribute_item_line(lines: &[&str], attr: usize) -> Option<usize> {
    let mut j = attr;
    while j < lines.len() {
        let code = lines[j].trim();
        if code.is_empty() || line_is_attribute_only(code) {
            j += 1;
            continue;
        }
        return Some(j);
    }
    None
}

/// True when the line holds only attributes (`#[...]`,
/// possibly several): nothing follows the closing `]` but
/// whitespace.
fn line_is_attribute_only(code: &str) -> bool {
    let mut rest = code.trim_start();
    if !rest.starts_with("#[") {
        return false;
    }
    while let Some(after) = rest.strip_prefix("#[") {
        let mut depth = 1;
        let mut end = None;
        for (i, ch) in after.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else {
            return false;
        };
        rest = after[end + 1..].trim_start();
        if rest.is_empty() {
            return true;
        }
        if !rest.starts_with("#[") {
            return false;
        }
    }
    false
}

/// The logical lines of a file for the pin scans, as
/// (first source line, text) pairs: a `use` whose `{` group
/// is still open continues onto the following lines until
/// the group closes, and so does a path split across lines.
/// A grouped import split across lines reads as one logical
/// line per item, each attributed to the line its item starts
/// on and carrying the `use` head, so a pin reports the line
/// naming the import; any other split statement reads as one
/// line on its first line. Other lines pass through unchanged.
/// String literals, char literals and comments are blanked
/// first, so a brace or path inside one cannot move the
/// join or trip a pin; newlines are kept, so the first
/// source line of each logical line stays exact.
pub fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let stripped = strip_text(text);
    let lines: Vec<&str> = stripped.lines().collect();
    let mut out = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let mut joined = lines[index].to_string();
        let mut end = index;
        while end + 1 < lines.len()
            && (use_group_open(&joined) || path_split_across_lines(&joined, lines[end + 1]))
        {
            end += 1;
            joined.push(' ');
            joined.push_str(lines[end]);
        }
        split_group_items(&lines, index, end, &joined, &mut out);
        index = end + 1;
    }
    out
}

/// The logical lines for one joined statement span
/// `start..=end`: when the span holds a `use` group split
/// across lines, the group reads as one logical line per item,
/// each attributed to the line its item starts on and carrying
/// the `use` head, so a pin reports the line naming the import;
/// the rest of the span reads as its own lines on their first
/// lines. A span with no multi-line group reads as the joined
/// statement on its first line, as before.
fn split_group_items(
    lines: &[&str],
    start: usize,
    end: usize,
    joined: &str,
    out: &mut Vec<(usize, String)>,
) {
    let mut tokens: Vec<(String, usize)> = Vec::new();
    for (offset, line) in lines[start..=end].iter().enumerate() {
        for token in line_tokens(line) {
            tokens.push((token, start + offset));
        }
    }
    let statements = split_statements(&tokens);
    let groups: Vec<Option<UseGroup>> = statements.iter().map(|stmt| use_group_in(stmt)).collect();
    if !groups
        .iter()
        .flatten()
        .any(|group| group.brace_line != group.close_line)
    {
        out.push((start, joined.to_string()));
        return;
    }
    for (stmt, group) in statements.iter().zip(groups) {
        emit_statement(stmt, group, out);
    }
}

/// A token span split into statements at `;` on brace depth 0;
/// a trailing statement without a `;` is its own statement.
fn split_statements(tokens: &[(String, usize)]) -> Vec<&[(String, usize)]> {
    let mut statements = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for i in 0..tokens.len() {
        match tokens[i].0.as_str() {
            "{" => depth += 1,
            "}" => depth -= 1,
            ";" if depth == 0 => {
                statements.push(&tokens[start..=i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < tokens.len() {
        statements.push(&tokens[start..]);
    }
    statements
}

/// A `use` group in a statement: the `use`, its `{` and its
/// matching `}`, with the top-level items between them.
struct UseGroup {
    use_index: usize,
    brace_index: usize,
    brace_line: usize,
    close_line: usize,
    items: Vec<(usize, usize)>,
}

/// The `use` group in the statement, if it holds one: the first
/// `{` after the `use` opens the group, and a `;` before any
/// `{` means the statement holds no group.
fn use_group_in(stmt: &[(String, usize)]) -> Option<UseGroup> {
    let use_index = stmt.iter().position(|(token, _)| token.as_str() == "use")?;
    let mut j = use_index + 1;
    while j < stmt.len() {
        match stmt[j].0.as_str() {
            "{" => {
                let brace_line = stmt[j].1;
                let mut depth = 1;
                let mut k = j + 1;
                while k < stmt.len() {
                    match stmt[k].0.as_str() {
                        "{" => depth += 1,
                        "}" => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(UseGroup {
                                    use_index,
                                    brace_index: j,
                                    brace_line,
                                    close_line: stmt[k].1,
                                    items: group_items(stmt, j + 1, k),
                                });
                            }
                        }
                        _ => {}
                    }
                    k += 1;
                }
                return None;
            }
            ";" => return None,
            _ => {}
        }
        j += 1;
    }
    None
}

/// The top-level items of a use group, as (first, last) token
/// indexes into the statement, between `start` (just past the
/// `{`) and `end` (the matching `}`): items are separated by
/// `,` on depth 1, and a nested `{ ... }` does not split.
fn group_items(stmt: &[(String, usize)], start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut items = Vec::new();
    let mut depth = 0;
    let mut item_start = None;
    let mut i = start;
    while i < end {
        match stmt[i].0.as_str() {
            "{" => {
                if item_start.is_none() {
                    item_start = Some(i);
                }
                depth += 1;
            }
            "}" => depth -= 1,
            "," if depth == 0 => {
                if let Some(first) = item_start.take() {
                    items.push((first, i - 1));
                }
            }
            _ => {
                if item_start.is_none() {
                    item_start = Some(i);
                }
            }
        }
        i += 1;
    }
    if let Some(first) = item_start {
        items.push((first, end - 1));
    }
    items
}

/// One statement of a span holding a multi-line use group, as
/// logical lines: a multi-line group reads as one line per item,
/// each attributed to the line its item starts on and carrying
/// the `use` head; any other statement reads as one line on its
/// first line.
fn emit_statement(
    stmt: &[(String, usize)],
    group: Option<UseGroup>,
    out: &mut Vec<(usize, String)>,
) {
    let Some(group) = group else {
        push_joined(stmt, out);
        return;
    };
    if group.brace_line == group.close_line || group.items.is_empty() {
        push_joined(stmt, out);
        return;
    }
    let head: Vec<&str> = stmt[group.use_index..=group.brace_index]
        .iter()
        .map(|(token, _)| token.as_str())
        .collect();
    let head = head.join(" ");
    for (first, last) in group.items {
        let first_line = stmt[first].1;
        let item: Vec<&str> = stmt[first..=last]
            .iter()
            .map(|(token, _)| token.as_str())
            .collect();
        out.push((first_line, format!("{} {} }}", head, item.join(" "))));
    }
}

/// A statement as one logical line on its first line, its
/// tokens joined with spaces.
fn push_joined(stmt: &[(String, usize)], out: &mut Vec<(usize, String)>) {
    let first_line = stmt[0].1;
    let text: Vec<&str> = stmt.iter().map(|(token, _)| token.as_str()).collect();
    out.push((first_line, text.join(" ")));
}

/// True when a path runs on from `line` onto `next`: the line
/// ends mid-path (`crate::`), the `::` separator itself is split
/// across the boundary (the line ends with a single `:` after a
/// segment and the next opens with `:`), or the line ends with a
/// path segment and the next line opens with the `::` that
/// continues it, so the two lines read as one. A `::` at the
/// start of the next line on its own does not join: the previous
/// line must end with a segment the `::` can continue.
fn path_split_across_lines(line: &str, next: &str) -> bool {
    let tokens = line_tokens(line);
    let ends_mid_path =
        tokens.len() >= 2 && tokens[tokens.len() - 2] == ":" && tokens[tokens.len() - 1] == ":";
    let next_tokens = line_tokens(next);
    let next_opens_with_separator =
        next_tokens.len() >= 2 && next_tokens[0] == ":" && next_tokens[1] == ":";
    let ends_with_segment = tokens.last().is_some_and(|token| {
        token
            .chars()
            .next()
            .is_some_and(|first| unicode_ident::is_xid_start(first) || first == '_')
    });
    let ends_with_single_colon = tokens.len() >= 2
        && tokens[tokens.len() - 1] == ":"
        && tokens[tokens.len() - 2]
            .chars()
            .next()
            .is_some_and(|first| unicode_ident::is_xid_start(first) || first == '_');
    let next_opens_with_colon = next_tokens.first().is_some_and(|token| token == ":");
    ends_mid_path
        || (next_opens_with_separator && ends_with_segment)
        || (ends_with_single_colon && next_opens_with_colon)
}

/// True when a `use` in `text` opens a `{` group that has
/// not closed yet and whose statement has not ended: the
/// group runs onto the following lines. A line can hold
/// several `use` statements, so every statement is checked:
/// a `;` ends one statement and the scan continues with
/// the next.
fn use_group_open(text: &str) -> bool {
    let tokens = line_tokens(text);
    let mut index = 0;
    while index < tokens.len() {
        let Some(offset) = tokens[index..].iter().position(|token| token == "use") else {
            return false;
        };
        let mut depth = 0;
        let mut j = index + offset + 1;
        while j < tokens.len() {
            match tokens[j].as_str() {
                "{" => depth += 1,
                "}" => depth -= 1,
                ";" if depth == 0 => break,
                _ => {}
            }
            j += 1;
        }
        if depth > 0 {
            return true;
        }
        index = j + 1;
    }
    false
}

/// A file with its string literals, char literals, `//`
/// comments and `/* */` block comments blanked, newlines
/// kept: the stripped text has the same lines as the
/// original, so a line number in one is a line number in
/// the other. Block comments nest, and block comments, raw strings
/// and string literals can run over several lines, so the scan
/// keeps its state across the whole file instead of
/// working line by line.
fn strip_text(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            let mut depth = 1;
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < chars.len() && depth > 0 {
                if chars[i] == '\n' {
                    out.push('\n');
                    i += 1;
                    continue;
                }
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    continue;
                }
                if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    continue;
                }
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if ch == '"' {
            out.push(' ');
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    out.push(' ');
                    i += 1;
                    if i < chars.len() {
                        if chars[i] == '\n' {
                            out.push('\n');
                        } else {
                            out.push(' ');
                        }
                        i += 1;
                    }
                    continue;
                }
                if chars[i] == '"' {
                    out.push(' ');
                    i += 1;
                    break;
                }
                if chars[i] == '\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            continue;
        }
        if ch == 'r' {
            let mut j = i + 1;
            let mut hashes = 0;
            while chars.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if chars.get(j) == Some(&'"') {
                for _ in i..=j {
                    out.push(' ');
                }
                i = j + 1;
                while i < chars.len() {
                    if chars[i] == '\n' {
                        out.push('\n');
                        i += 1;
                        continue;
                    }
                    if chars[i] == '"' {
                        let mut k = i + 1;
                        let mut h = 0;
                        while h < hashes && chars.get(k) == Some(&'#') {
                            h += 1;
                            k += 1;
                        }
                        if h == hashes {
                            for _ in i..k {
                                out.push(' ');
                            }
                            i = k;
                            break;
                        }
                    }
                    out.push(' ');
                    i += 1;
                }
                continue;
            }
        }
        if ch == '\'' {
            // A `'` opens a char literal only when its closing
            // quote is one character (or one escape) ahead;
            // anything else is a lifetime tick, left in place
            // so a path between two ticks stays visible.
            let mut j = i + 1;
            if chars.get(j) == Some(&'\\') {
                j += 1;
                if chars.get(j) == Some(&'u') {
                    j += 1;
                    if chars.get(j) == Some(&'{') {
                        while j < chars.len() && chars[j] != '}' {
                            j += 1;
                        }
                        j += 1;
                    }
                } else if chars.get(j) == Some(&'x') {
                    j += 3;
                } else if j < chars.len() && chars[j] != '\n' {
                    j += 1;
                }
            } else if j < chars.len() && chars[j] != '\n' {
                j += 1;
            }
            if chars.get(j) == Some(&'\'') {
                for _ in i..=j {
                    out.push(' ');
                }
                i = j + 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// A line with its string literals, char literals and
/// comments stripped, so a brace or path inside one cannot
/// move a count or trip a pin. A line on its own cannot tell
/// whether a block comment started above it; file scans strip
/// the whole file with `strip_text` first.
pub fn strip_strings_and_comments(line: &str) -> String {
    strip_text(line)
}

/// The tokens of a line: runs of XID_Continue characters form one
/// token and any other non-whitespace character is a token on its
/// own, whitespace dropped, so a path reads the same however it is
/// spaced. A lone combining mark is a token on its own: it can
/// continue an identifier but cannot start one.
pub fn line_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in line.chars() {
        if unicode_ident::is_xid_continue(ch) {
            current.push(ch);
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            if !ch.is_whitespace() {
                tokens.push(ch.to_string());
            }
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// True when a line names a module from one of `roots` in any
/// spelling: a plain
/// path, a grouped import, or the same path with whitespace
/// between its parts. `is_target` tests the first segment of
/// the named module; a segment under another path does not
/// count, and a path inside a string literal or comment does
/// not count.
pub fn line_names_crate_item(line: &str, roots: &[&str], is_target: fn(&str) -> bool) -> bool {
    let cleaned = strip_strings_and_comments(line);
    let tokens = line_tokens(&cleaned);
    let mut i = 0;
    while i + 2 < tokens.len() {
        if roots.contains(&tokens[i].as_str()) && tokens[i + 1] == ":" && tokens[i + 2] == ":" {
            if i + 3 < tokens.len() && is_target(&tokens[i + 3]) {
                return true;
            }
            if i + 3 < tokens.len()
                && tokens[i + 3] == "{"
                && group_names_item(&tokens, i + 4, is_target)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// True when a `{ ... }` use group starting at `tokens[start]`
/// (just past the `{`) imports a module `is_target` names: an
/// item whose first segment it names, or `self::` naming one.
fn group_names_item(tokens: &[String], start: usize, is_target: fn(&str) -> bool) -> bool {
    let mut depth = 1;
    let mut item_start = true;
    let mut j = start;
    while j < tokens.len() && depth > 0 {
        match tokens[j].as_str() {
            "{" => {
                depth += 1;
                item_start = false;
            }
            "}" => {
                depth -= 1;
                item_start = false;
            }
            "," if depth == 1 => item_start = true,
            _ if depth == 1 && item_start && is_target(&tokens[j]) => return true,
            _ if depth == 1
                && item_start
                && tokens[j] == "self"
                && tokens.get(j + 1).is_some_and(|t| t == ":")
                && tokens.get(j + 2).is_some_and(|t| t == ":")
                && tokens.get(j + 3).is_some_and(|t| is_target(t)) =>
            {
                return true;
            }
            _ => {
                if depth == 1 {
                    item_start = false;
                }
            }
        }
        j += 1;
    }
    false
}

/// True when a line names the `changelog` module from `crate`,
/// `super` or the crate name `geectl`: a plain path, a grouped
/// import, or the same path with whitespace between its parts.
/// A `changelog` segment under another path
/// (`crate::foo::changelog`) does not count, and a path inside a
/// string literal or comment does not count.
pub fn line_names_crate_changelog(line: &str) -> bool {
    line_names_crate_item(line, &["crate", "super", "geectl"], |name| {
        name == "changelog"
    })
}

/// True when a line names the `gitea` module from `crate`,
/// `super` or the crate name `geectl`: a plain path, a grouped
/// import, or the same path with whitespace between its parts.
/// A `gitea` segment under another path
/// (`crate::foo::gitea`) does not count. A mention inside a
/// string literal, a `//` comment or a `/* */` block comment
/// does not count.
pub fn line_names_crate_gitea(line: &str) -> bool {
    line_names_crate_item(line, &["crate", "super", "geectl"], |name| name == "gitea")
}

/// True when a line names the CLI layer from `crate`, `super`,
/// the crate name `geectl`, or `self`: `cli` itself or a
/// `cli_*` module, in any spelling — a plain path, a grouped
/// import, or the same path with whitespace between its parts.
/// `self::cli` names the CLI layer in `lib.rs`, where `self`
/// is the crate root. A longer name sharing the prefix
/// (`client`, `clipboard`) does not count, and a path inside a
/// string literal or comment does not count.
pub fn line_names_crate_cli(line: &str) -> bool {
    line_names_crate_item(line, &["crate", "super", "geectl", "self"], |name| {
        name == "cli" || name.starts_with("cli_")
    })
}

/// True when a line imports from `crate::obs`, `super::obs` or
/// `geectl::obs` anything other than `ObsClient`: a plain
/// `<root>::obs::<Other>` path, a grouped
/// import naming anything but `ObsClient`, or the `obs` module
/// itself. `ObsClient`, however spelled — plain, grouped,
/// aliased, or with whitespace between the path parts — does not
/// count, and an `obs` segment under another path
/// (`crate::foo::obs`) does not count. A path inside a string
/// literal or comment does not count.
pub fn line_imports_obs_beyond_obs_client(line: &str) -> bool {
    let cleaned = strip_strings_and_comments(line);
    let tokens = line_tokens(&cleaned);
    let roots = ["crate", "super", "geectl"];
    let mut i = 0;
    while i + 2 < tokens.len() {
        if roots.contains(&tokens[i].as_str()) && tokens[i + 1] == ":" && tokens[i + 2] == ":" {
            if i + 3 < tokens.len()
                && tokens[i + 3] == "obs"
                && obs_use_is_beyond_obs_client(&tokens, i + 4)
            {
                return true;
            }
            if i + 3 < tokens.len()
                && tokens[i + 3] == "{"
                && crate_group_imports_obs_beyond_obs_client(&tokens, i + 4)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// True when an `obs` segment, with the tokens at `after_obs`
/// following it, is used for anything but `ObsClient`: the `obs`
/// module itself, an `obs::<Other>` path, or an `obs::{...}`
/// group naming anything but `ObsClient`.
fn obs_use_is_beyond_obs_client(tokens: &[String], after_obs: usize) -> bool {
    let double_colon = tokens.get(after_obs).is_some_and(|t| t == ":")
        && tokens.get(after_obs + 1).is_some_and(|t| t == ":");
    if !double_colon {
        return true;
    }
    match tokens.get(after_obs + 2).map(String::as_str) {
        Some("ObsClient") => false,
        Some("{") => group_under_obs_beyond_obs_client(tokens, after_obs + 3),
        _ => true,
    }
}

/// True when a `{ ... }` use group under `obs`, starting at
/// `tokens[start]` (just past the `{`), imports anything but
/// `ObsClient`: an item whose first segment is not `ObsClient`,
/// or `self` naming the `obs` module itself.
fn group_under_obs_beyond_obs_client(tokens: &[String], start: usize) -> bool {
    let mut depth = 1;
    let mut item_start = true;
    let mut j = start;
    while j < tokens.len() && depth > 0 {
        match tokens[j].as_str() {
            "{" => {
                depth += 1;
                item_start = false;
            }
            "}" => {
                depth -= 1;
                item_start = false;
            }
            "," if depth == 1 => item_start = true,
            "ObsClient" if depth == 1 && item_start => {
                item_start = false;
            }
            "self"
                if depth == 1
                    && item_start
                    && tokens.get(j + 1).is_some_and(|t| t == ":")
                    && tokens.get(j + 2).is_some_and(|t| t == ":")
                    && tokens.get(j + 3).is_some_and(|t| t == "ObsClient") =>
            {
                item_start = false;
            }
            _ if depth == 1 && item_start => return true,
            _ => {
                if depth == 1 {
                    item_start = false;
                }
            }
        }
        j += 1;
    }
    false
}

/// True when a `{ ... }` use group starting at `tokens[start]`
/// (just past the `{`) imports `obs` for anything but `ObsClient`:
/// the `obs` module itself, an `obs::<Other>` path, or an
/// `obs::{...}` group naming anything but `ObsClient`.
fn crate_group_imports_obs_beyond_obs_client(tokens: &[String], start: usize) -> bool {
    let mut depth = 1;
    let mut item_start = true;
    let mut j = start;
    while j < tokens.len() && depth > 0 {
        match tokens[j].as_str() {
            "{" => {
                depth += 1;
                item_start = false;
            }
            "}" => {
                depth -= 1;
                item_start = false;
            }
            "," if depth == 1 => item_start = true,
            "obs" if depth == 1 && item_start => {
                if obs_use_is_beyond_obs_client(tokens, j + 1) {
                    return true;
                }
                item_start = false;
            }
            "self"
                if depth == 1
                    && item_start
                    && tokens.get(j + 1).is_some_and(|t| t == ":")
                    && tokens.get(j + 2).is_some_and(|t| t == ":")
                    && tokens.get(j + 3).is_some_and(|t| t == "obs") =>
            {
                if obs_use_is_beyond_obs_client(tokens, j + 4) {
                    return true;
                }
                item_start = false;
            }
            _ => {
                if depth == 1 {
                    item_start = false;
                }
            }
        }
        j += 1;
    }
    false
}

/// The module name a `mod <name>;` declaration on the line
/// names, if the line is one.
pub fn declared_module(code: &str) -> Option<String> {
    let tokens = line_tokens(code);
    let mut k = 0;
    while k + 2 < tokens.len() {
        if tokens[k] == "mod" && tokens[k + 2] == ";" {
            return Some(tokens[k + 1].clone());
        }
        k += 1;
    }
    None
}

/// The module name a `mod <name> {` declaration on the line
/// names, if the line is one.
pub fn declared_inline_module(code: &str) -> Option<String> {
    let tokens = line_tokens(code);
    let mut k = 0;
    while k + 2 < tokens.len() {
        if tokens[k] == "mod" && tokens[k + 2] == "{" {
            return Some(tokens[k + 1].clone());
        }
        k += 1;
    }
    None
}

/// The module declaration on the line at `item`, if the line
/// is one: its name and, for an inline module, the line
/// holding its opening `{` — the `{` on the same line, or,
/// for an Allman brace, on the next non-empty line. A
/// `mod <name>;` declaration is the declared form, with no
/// brace line. One rule for both `test_module_ranges` and
/// `declares_test_only_module`, so the two never drift apart.
fn module_declaration(lines: &[&str], item: usize) -> Option<(String, Option<usize>)> {
    let code = lines[item];
    if let Some(name) = declared_module(code) {
        return Some((name, None));
    }
    if let Some(name) = declared_inline_module(code) {
        return Some((name, Some(item)));
    }
    let tokens = line_tokens(code);
    let mut k = 0;
    while k < tokens.len() {
        if tokens[k] == "mod" && k + 1 < tokens.len() && k + 2 == tokens.len() {
            let mut j = item + 1;
            while j < lines.len() {
                let next = lines[j].trim();
                if next.is_empty() {
                    j += 1;
                    continue;
                }
                if next.starts_with('{') {
                    return Some((tokens[k + 1].clone(), Some(j)));
                }
                return None;
            }
            return None;
        }
        k += 1;
    }
    None
}

/// True when `file` is a test-only module: the module file
/// that declares it carries the declaration under
/// `#[cfg(test)]` (`#[cfg(test)] mod test_support;` declares
/// `test_support.rs` test-only, though the file itself
/// carries no attribute). A module at the crate root is
/// declared by `lib.rs` or `main.rs`.
pub fn is_test_only_module(file: &Path) -> bool {
    let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) else {
        return false;
    };
    let Some(parent) = file.parent() else {
        return false;
    };
    let declaring = [
        parent.join("mod.rs"),
        parent.with_extension("rs"),
        parent.join("lib.rs"),
        parent.join("main.rs"),
    ];
    declaring.iter().any(|candidate| {
        candidate.as_path() != file
            && fs::read_to_string(candidate)
                .is_ok_and(|text| declares_test_only_module(&text, stem))
    })
}

/// True when `text` declares `stem` as a module under
/// `#[cfg(test)]`: the first module declaration after an
/// attribute names `stem`. A later declaration on the next
/// lines does not count — the attribute applies to the item
/// directly after it, so a plain module listed after a
/// test-only one stays a plain module — but a second
/// attribute further down the file still declares its own
/// module test-only.
pub fn declares_test_only_module(text: &str, stem: &str) -> bool {
    let stripped = strip_text(text);
    let lines: Vec<&str> = stripped.lines().collect();
    let mut index = 0;
    while index < lines.len() {
        if lines[index].contains("#[cfg(test)]")
            && let Some(item) = attribute_item_line(&lines, index)
        {
            if let Some((name, _)) = module_declaration(&lines, item)
                && name == stem
            {
                return true;
            }
            index = item + 1;
            continue;
        }
        index += 1;
    }
    false
}

/// True when one logical library line bypasses `crate::env`:
/// it reads the process environment or the temporary directory
/// directly, builds a process command, or spawns a thread
/// unwrapped. Aliased imports count: `env::var` after
/// `use std::env;`, a renamed module import, and a grouped
/// import naming a banned item all bypass, as do a
/// builder-chained spawn and a spawn on a renamed scope or
/// builder receiver. A child command spawns through a `cmd` /
/// `command` receiver or a method chain; any other `.spawn(`
/// receiver is a thread spawn. `builder_chain` carries a
/// builder expression split across lines, so its chained
/// `.spawn(` line counts too.
pub fn line_bypasses_crate_env(line: &str, builder_chain: bool) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    let compact = compact.replace("crate::env::", "");
    if [
        "env::var",
        "env::set_var",
        "env::remove_var",
        "env::temp_dir",
        "env::home_dir",
        "try_from_env",
        "thread::spawn",
        "std::envas",
        "crate::envas",
        "std::threadas",
        "std::env::*",
        "std::thread::*",
        "::Commandas",
        "{Commandas",
        ",Commandas",
    ]
    .iter()
    .any(|pattern| compact.contains(pattern))
    {
        return true;
    }
    if grouped_import_bans(
        &compact,
        "std::env::{",
        &[
            "var",
            "var_os",
            "vars",
            "vars_os",
            "set_var",
            "remove_var",
            "temp_dir",
            "home_dir",
        ],
    ) || grouped_import_bans(&compact, "std::thread::{", &["spawn"])
    {
        return true;
    }
    // A clap command on the line does not exempt a process
    // command beside it: count both shapes.
    if compact.matches("Command::new(").count() > compact.matches("clap::Command::new(").count() {
        return true;
    }
    if compact.contains(".spawn_scoped(") {
        return true;
    }
    let builder = compact.contains("thread::Builder") || bare_builder(&compact);
    for (at, _) in compact.match_indices(".spawn(") {
        let ident: String = compact[..at]
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if ident.is_empty() {
            // A method chain: a child command chain is fine, a
            // builder chain on this line or split across lines
            // is a thread spawn.
            if builder || builder_chain {
                return true;
            }
        } else if !(ident.contains("cmd") || ident.contains("command")) {
            return true;
        }
    }
    false
}

/// True when a grouped import `prefix...}` names one of the
/// banned items, plain or renamed (`var as read_var`).
fn grouped_import_bans(compact: &str, prefix: &str, banned: &[&str]) -> bool {
    let Some(start) = compact.find(prefix) else {
        return false;
    };
    let group = &compact[start + prefix.len()..];
    let group = group.split('}').next().unwrap_or(group);
    group.split(',').any(|item| {
        banned
            .iter()
            .any(|name| item == *name || item.starts_with(&format!("{name}as")))
    })
}

/// True when a builder expression is still open after `line`:
/// a `thread::Builder` (or bare `Builder::`) not yet closed by
/// a `;`, unless the `crate::env` spawn wrappers consume it on
/// the same line.
pub fn builder_chain_open_after(line: &str, was_open: bool) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains(';') {
        return false;
    }
    if compact.contains("spawn_with_builder(") || compact.contains("spawn_scoped_with_builder(") {
        return was_open;
    }
    was_open || compact.contains("thread::Builder") || bare_builder(&compact)
}

/// True when `compact` names a bare `Builder::` path: not a
/// longer identifier (`UrlBuilder::`) and not another module's
/// builder (`tempfile::Builder::`).
fn bare_builder(compact: &str) -> bool {
    let mut rest = compact;
    while let Some(at) = rest.find("Builder::") {
        let before = &rest[..at];
        let prev = before.chars().last();
        if prev.is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == ':')) {
            return true;
        }
        rest = &rest[at + "Builder::".len()..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_allman_brace() {
        let text = "#[cfg(test)]\nmod tests\n{\n    fn helper() {}\n}\nuse crate::cli_gitea::gitea_client;\n";
        assert_eq!(test_module_ranges(text), vec![(1, 4)]);
    }

    #[test]
    fn probe_multi_line_string_brace() {
        let text = "#[cfg(test)]\nmod tests {\n    fn helper() {\n        let s = \"aaa\n{bbb\";\n    }\n}\nuse crate::cli_gitea::gitea_client;\n";
        assert_eq!(test_module_ranges(text), vec![(1, 6)]);
    }

    #[test]
    fn probe_lib_rs_declaring_module() {
        let root = crate::env::temp_dir().join(format!("geectl-pin-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("scratch dir creates");
        fs::write(
            root.join("lib.rs"),
            "#[cfg(test)]\nmod probe;\nmod production;\n",
        )
        .expect("lib.rs writes");
        fs::write(root.join("probe.rs"), "fn probe() {}\n").expect("probe.rs writes");
        fs::write(root.join("production.rs"), "fn production() {}\n")
            .expect("production.rs writes");
        assert!(is_test_only_module(&root.join("probe.rs")));
        assert!(!is_test_only_module(&root.join("production.rs")));
        fs::remove_dir_all(&root).expect("scratch dir removes");
    }

    #[test]
    fn probe_grouped_import_token_line() {
        let grouped = "use crate::{\n    branch_marker::validate_git_branch_name_for_clone,\n    cli_gitea::gitea_client,\n    maintainership::parse_maintainership,\n};\n";
        let logical = logical_lines(grouped);
        let attributed: Vec<usize> = logical
            .iter()
            .filter(|(_, line)| line.contains("cli_gitea"))
            .map(|(n, _)| *n)
            .collect();
        assert_eq!(attributed, vec![2]);
    }

    #[test]
    fn control_block_comment_brace() {
        let text = "#[cfg(test)]\nmod tests {\n    /* { */\n    fn helper() {}\n}\nuse crate::cli_gitea::gitea_client;\n";
        assert_eq!(test_module_ranges(text), vec![(1, 4)]);
    }

    #[test]
    fn control_plain_range() {
        let text = "#[cfg(test)]\nmod tests {\n    fn helper() {}\n}\n";
        assert_eq!(test_module_ranges(text), vec![(1, 3)]);
    }

    #[test]
    fn control_declared_module() {
        let text = "#[cfg(test)]\nmod tests;\nfn helper() {}\n";
        assert_eq!(test_module_ranges(text), vec![(1, 1)]);
    }

    #[test]
    fn line_names_crate_changelog_catches_grouped_and_spaced_paths() {
        assert!(line_names_crate_changelog(
            "use crate::changelog::ValidationReport;"
        ));
        assert!(line_names_crate_changelog(
            "use crate::{changelog::ValidationReport};"
        ));
        assert!(line_names_crate_changelog("use crate::{changelog as c};"));
        assert!(line_names_crate_changelog(
            "use crate :: changelog :: ValidationReport;"
        ));
        assert!(line_names_crate_changelog("use crate::{other, changelog};"));
        assert!(line_names_crate_changelog("use crate::{self::changelog};"));
        assert!(line_names_crate_changelog("let x = crate::changelog::FOO;"));
        assert!(line_names_crate_changelog(
            "use super::changelog::ValidationReport;"
        ));
        assert!(line_names_crate_changelog(
            "use super::super::changelog::ValidationReport;"
        ));
        assert!(line_names_crate_changelog(
            "use geectl::changelog::ValidationReport;"
        ));
        assert!(line_names_crate_changelog(
            "use super::{changelog::ValidationReport};"
        ));
        assert!(!line_names_crate_changelog("use super::foo::changelog;"));
        assert!(!line_names_crate_changelog("use geectl::foo::changelog;"));
        assert!(!line_names_crate_changelog("use crate::foo::changelog;"));
        assert!(!line_names_crate_changelog("use crate::{foo::changelog};"));
        assert!(!line_names_crate_changelog(
            "use crate::changelog_names_cve;"
        ));
        assert!(!line_names_crate_changelog(
            "pub use self::types::changelog_names_cve;"
        ));
        assert!(line_names_crate_changelog(
            "use crate::{\n    changelog::ValidationReport,\n};"
        ));
        assert!(line_names_crate_changelog(
            "use crate::{\n    other,\n    changelog,\n};"
        ));
        assert!(!line_names_crate_changelog(
            "let _probe = \"crate::changelog\";"
        ));
        assert!(!line_names_crate_changelog(
            "// see crate::changelog for the report shape"
        ));
        assert!(!line_names_crate_changelog("/* crate::changelog */"));
        assert!(!line_names_crate_changelog("let changelog = 1;"));
    }

    #[test]
    fn line_imports_obs_beyond_obs_client_catches_other_obs_uses() {
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs::ObsClient;"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs::{ObsClient};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs::{self::ObsClient};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs::ObsClient as Client;"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::{obs::ObsClient};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::{obs::{ObsClient}};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::{self::obs::ObsClient};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate :: obs :: ObsClient;"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "let c = crate::obs::ObsClient::new();"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs_name::{spelling_key};"
        ));
        assert!(!line_imports_obs_beyond_obs_client("use crate::foo::obs;"));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::test_support::FakeHttp;"
        ));
        assert!(line_imports_obs_beyond_obs_client("use crate::obs::Foo;"));
        assert!(line_imports_obs_beyond_obs_client("use crate::obs;"));
        assert!(line_imports_obs_beyond_obs_client("use crate::obs as o;"));
        assert!(line_imports_obs_beyond_obs_client("use crate::{obs};"));
        assert!(line_imports_obs_beyond_obs_client("use crate::{obs as o};"));
        assert!(line_imports_obs_beyond_obs_client("use crate::{obs::Foo};"));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::{ObsClient, Foo};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::{test_support};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::{self};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::{self::obs::Foo};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::{\n    obs::ObsClient,\n};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::{\n    obs::PackageMeta,\n};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::{\n    ObsClient,\n    Foo,\n};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "let _probe = \"crate::obs::Foo\";"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "// use crate::obs::Foo"
        ));
        assert!(!line_imports_obs_beyond_obs_client("/* crate::obs::Foo */"));
        assert!(line_imports_obs_beyond_obs_client(
            "let x = crate::obs::FOO;"
        ));
        assert!(line_imports_obs_beyond_obs_client("use super::obs::Foo;"));
        assert!(line_imports_obs_beyond_obs_client(
            "use super::super::obs::Foo;"
        ));
        assert!(line_imports_obs_beyond_obs_client("use geectl::obs::Foo;"));
        assert!(line_imports_obs_beyond_obs_client("use super::{obs::Foo};"));
        assert!(line_imports_obs_beyond_obs_client("use super::obs;"));
        assert!(!line_imports_obs_beyond_obs_client(
            "use super::obs::ObsClient;"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use geectl::obs::ObsClient;"
        ));
        assert!(!line_imports_obs_beyond_obs_client("use super::foo::obs;"));
    }

    #[test]
    fn declares_test_only_module_stops_at_the_first_module() {
        let text = "#[cfg(test)]\npub(crate) mod test_support;\npub(crate) mod types;\n";
        assert!(declares_test_only_module(text, "test_support"));
        assert!(!declares_test_only_module(text, "types"));
        let inline = "#[cfg(test)]\nmod tests {\nmod foo;\n";
        assert!(declares_test_only_module(inline, "tests"));
        assert!(!declares_test_only_module(inline, "foo"));
        let second = "#[cfg(test)]\npub(crate) mod test_support;\npub(crate) mod types;\n#[cfg(test)]\npub(crate) mod other;\n";
        assert!(declares_test_only_module(second, "test_support"));
        assert!(!declares_test_only_module(second, "types"));
        assert!(declares_test_only_module(second, "other"));
    }

    #[test]
    fn test_module_ranges_ignores_braces_in_block_comments() {
        let text = "#[cfg(test)]\nmod probe { /* { */ }\nuse crate::changelog::ValidationReport;\n";
        assert_eq!(test_module_ranges(text), vec![(1, 1)]);
    }

    #[test]
    fn test_module_ranges_reaches_a_module_below_attributes_and_docs() {
        let text = "#[cfg(test)]\n#[allow(dead_code)]\n/// docs\nmod probe {\n    use crate::changelog::ValidationReport;\n}\n";
        assert_eq!(test_module_ranges(text), vec![(3, 5)]);
        let plain = "#[cfg(test)]\nfn helper() {}\nmod production {\n}\n";
        assert_eq!(test_module_ranges(plain), vec![]);
    }

    #[test]
    fn logical_lines_joins_a_split_grouped_import() {
        let text =
            "use crate::{\n    changelog::ValidationReport,\n};\nuse crate::obs::ObsClient;\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 2);
        assert_eq!(logical[0].0, 1);
        assert!(line_names_crate_changelog(&logical[0].1));
        assert_eq!(logical[1].0, 3);
        let closed = "use crate::{a}; fn f() {\n    let x = 1;\n}\n";
        assert_eq!(logical_lines(closed).len(), 3);
    }

    #[test]
    fn lifetime_ticks_do_not_swallow_a_path() {
        assert!(line_names_crate_changelog(
            "fn probe<'a>(x: crate::changelog::ValidationReport<'a>) {}"
        ));
        assert!(line_names_crate_changelog(
            "struct Probe<'a> { field: crate::changelog::ValidationReport<'a> }"
        ));
        assert!(line_names_crate_changelog(
            "fn check<'a>(x: &'a str) -> &'a crate::changelog::ValidationReport { panic!(\"don't\") }"
        ));
        assert!(line_names_crate_changelog(
            "let _v: &'a crate::changelog::ValidationReport; let _s = \"don't\";"
        ));
        assert!(line_names_crate_changelog(
            "let _v: &'a crate::changelog::ValidationReport; let _s = \"dont\";"
        ));
        assert!(line_names_crate_changelog(
            "let c = '{'; let x = crate::changelog::ValidationReport;"
        ));
        assert!(!line_names_crate_changelog("let c = '{';"));
        assert!(line_names_crate_changelog(
            "let c = '\\x41'; let x = crate::changelog::ValidationReport;"
        ));
        assert!(line_names_crate_changelog(
            "let c = '\\u{1F600}'; let x = crate::changelog::ValidationReport;"
        ));
    }

    #[test]
    fn logical_lines_joins_a_second_use_group_on_one_line() {
        let text = "use crate::obs; use crate::{\n    changelog::ValidationReport,\n};\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 2);
        assert_eq!(logical[0].0, 0);
        assert!(!line_names_crate_changelog(&logical[0].1));
        assert_eq!(logical[1].0, 1);
        assert!(line_names_crate_changelog(&logical[1].1));
        let closed = "use crate::obs; fn f() {\n    let x = 1;\n}\n";
        assert_eq!(logical_lines(closed).len(), 3);
    }

    #[test]
    fn logical_lines_joins_a_path_split_across_lines() {
        let text = "fn probe(_x: crate::\n    changelog::ValidationReport) {}\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 1);
        assert_eq!(logical[0].0, 0);
        assert!(line_names_crate_changelog(&logical[0].1));
        let other_way = "fn probe(_x: crate\n    ::changelog::ValidationReport) {}\n";
        let logical = logical_lines(other_way);
        assert_eq!(logical.len(), 1);
        assert!(line_names_crate_changelog(&logical[0].1));
        let joined = "fn probe(_x: crate::changelog::ValidationReport) {}\n";
        assert_eq!(logical_lines(joined).len(), 1);
    }

    #[test]
    fn logical_lines_joins_a_path_split_across_lines_after_a_non_ascii_segment() {
        let text = "fn probe(_x: th\u{e9}\n    ::changelog::ValidationReport) {}\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 1);
        assert_eq!(logical[0].0, 0);
    }

    #[test]
    fn logical_lines_joins_a_path_split_across_lines_after_a_non_ascii_segment_with_a_digit() {
        let text = "fn probe(_x: th\u{e9}2\n    ::changelog::ValidationReport) {}\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 1);
        assert_eq!(logical[0].0, 0);
    }

    #[test]
    fn line_tokens_groups_a_non_ascii_identifier() {
        assert_eq!(line_tokens("th\u{e9}2"), vec!["th\u{e9}2".to_string()]);
    }

    #[test]
    fn line_tokens_combining_mark_groups_with_an_identifier_but_not_across_whitespace() {
        assert_eq!(line_tokens("\u{345}"), vec!["\u{345}".to_string()]);
        assert_eq!(line_tokens("a\u{345}"), vec!["a\u{345}".to_string()]);
        assert_eq!(
            line_tokens("foo \u{345} bar"),
            vec!["foo".to_string(), "\u{345}".to_string(), "bar".to_string()]
        );
    }

    #[test]
    fn logical_lines_do_not_join_after_a_lone_non_identifier_start() {
        let text = "fn probe(_x: foo \u{345}\n    ::changelog::ValidationReport) {}\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 2);
    }

    #[test]
    fn logical_lines_joins_a_path_split_at_the_separator() {
        let text = "use crate:\n    :gitea::GiteaClient;\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 1);
        assert_eq!(logical[0].0, 0);
        assert!(line_names_crate_gitea(&logical[0].1));
        let closed = "fn probe() {\n    let x = 1;\n    :gitea::GiteaClient;\n}\n";
        let logical = logical_lines(closed);
        assert_eq!(logical.len(), 4);
        assert_eq!(logical[2].0, 2);
        assert!(!line_names_crate_gitea(&logical[2].1));
    }

    #[test]
    fn logical_lines_do_not_join_a_leading_separator_after_a_closed_line() {
        let text = "fn probe() {\n    let x = 1;\n    ::changelog::ValidationReport;\n}\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 4);
        assert_eq!(logical[2].0, 2);
        assert!(!line_names_crate_changelog(&logical[2].1));
    }

    #[test]
    fn test_only_module_declaration_is_recognised() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("obs");
        assert!(is_test_only_module(&root.join("test_support.rs")));
        assert!(!is_test_only_module(&root.join("forward_check.rs")));
        assert!(!is_test_only_module(&root.join("mod.rs")));
        assert!(!is_test_only_module(&root.join("types.rs")));
    }

    #[test]
    fn line_names_crate_gitea_catches_grouped_and_spaced_paths() {
        assert!(line_names_crate_gitea("use crate::gitea::GiteaClient;"));
        assert!(line_names_crate_gitea("use crate::{gitea::GiteaClient};"));
        assert!(line_names_crate_gitea("use crate::{gitea as g};"));
        assert!(line_names_crate_gitea("use crate :: gitea :: GiteaClient;"));
        assert!(line_names_crate_gitea("use crate::{other, gitea};"));
        assert!(line_names_crate_gitea("use crate::{self::gitea};"));
        assert!(line_names_crate_gitea("let x = crate::gitea::FOO;"));
        assert!(line_names_crate_gitea("use super::gitea::GiteaClient;"));
        assert!(line_names_crate_gitea(
            "use super::super::gitea::GiteaClient;"
        ));
        assert!(line_names_crate_gitea("use geectl::gitea::GiteaClient;"));
        assert!(line_names_crate_gitea("use super::{gitea::GiteaClient};"));
        assert!(!line_names_crate_gitea("use super::foo::gitea;"));
        assert!(!line_names_crate_gitea("use geectl::foo::gitea;"));
        assert!(!line_names_crate_gitea("use crate::foo::gitea;"));
        assert!(!line_names_crate_gitea("use crate::{foo::gitea};"));
        assert!(!line_names_crate_gitea("use crate::gitea_client;"));
        assert!(!line_names_crate_gitea("let gitea = 1;"));
        assert!(!line_names_crate_gitea("let s = \"crate::gitea\";"));
        assert!(!line_names_crate_gitea("// use crate::gitea::GiteaClient;"));
        assert!(!line_names_crate_gitea(
            "/* use crate::gitea::GiteaClient; */"
        ));
        assert!(!line_names_crate_gitea("/** Doc naming crate::gitea. */"));
        assert!(!line_names_crate_gitea(
            "let s = \"x\"; /* use crate::gitea::GiteaClient; */"
        ));
        assert!(strip_strings_and_comments("    obs: &'a ObsClient<'a>,").contains("ObsClient"));
        for literal in ["'{';", "'\\n';", "'\\x41';", "'\\u{41}';", "'\\'';"] {
            assert_eq!(
                line_tokens(&strip_strings_and_comments(&format!("let c = {literal}"))),
                ["let", "c", "=", ";"].map(String::from).to_vec()
            );
        }
        assert!(line_names_crate_gitea(
            "struct P<'a, 'b> { f: &'a crate::gitea::GiteaClient<'a>, o: &'b u8 }"
        ));
    }

    #[test]
    fn grouped_import_lines_attribute_the_item() {
        let grouped = "use crate::{\n    branch_marker::validate_git_branch_name_for_clone,\n    gitea::GiteaClient,\n    maintainership::parse_maintainership,\n};\n";
        assert_eq!(lines_naming_gitea(grouped), vec![2]);
        let grouped_packed = "use crate::{\n    branch_marker::validate_git_branch_name_for_clone, gitea::GiteaClient,\n    maintainership::parse_maintainership,\n};\n";
        assert_eq!(lines_naming_gitea(grouped_packed), vec![1]);
        let grouped_self = "use crate::{\n    self::gitea,\n};\n";
        assert_eq!(lines_naming_gitea(grouped_self), vec![1]);
        // A path split across lines reads on its first line.
        let split = "use crate::\n    gitea::GiteaClient;\n";
        assert_eq!(lines_naming_gitea(split), vec![0]);
        let clean = "use crate::{\n    branch_marker::validate_git_branch_name_for_clone,\n    maintainership::parse_maintainership,\n};\n";
        assert!(lines_naming_gitea(clean).is_empty());
        assert!(lines_naming_gitea("use crate::{foo::{gitea}};\n").is_empty());
        assert!(lines_naming_gitea("let s = \"crate::gitea\";\n").is_empty());
        assert!(lines_naming_gitea("// use crate::gitea::GiteaClient;\n").is_empty());
        assert!(lines_naming_gitea("/* use crate::gitea::GiteaClient; */\n").is_empty());
        assert!(
            lines_naming_gitea(
                "/* use crate::gitea::GiteaClient;\n   still a comment */\nuse crate::foo::Bar;\n"
            )
            .is_empty()
        );
        assert_eq!(
            lines_naming_gitea(
                "/* use crate::gitea::GiteaClient; */\nuse crate::gitea::GiteaClient;\n"
            ),
            vec![1]
        );
    }

    fn lines_naming_gitea(text: &str) -> Vec<usize> {
        logical_lines(text)
            .into_iter()
            .filter(|(_, line)| line_names_crate_gitea(line))
            .map(|(index, _)| index)
            .collect()
    }

    #[test]
    fn block_comment_brace_does_not_extend_test_module_range() {
        let text = "#[cfg(test)]\nmod probe_hide {\n    /* { */\n    fn probe_fn() {}\n}\nuse crate::gitea::GiteaClient;\n";
        assert_eq!(test_module_ranges(text), vec![(1, 4)]);
        assert_eq!(lines_naming_gitea(text), vec![5]);
        let spanning = "#[cfg(test)]\nmod probe_hide {\n    /* {\n    still a comment */\n    fn probe_fn() {}\n}\nuse crate::gitea::GiteaClient;\n";
        assert_eq!(test_module_ranges(spanning), vec![(1, 5)]);
        assert_eq!(lines_naming_gitea(spanning), vec![6]);
    }

    #[test]
    fn test_only_declaration_names_the_declared_module_only() {
        let text = "#[cfg(test)]\npub(crate) mod test_support;\npub(crate) mod types;\n";
        assert!(declares_test_only_module(text, "test_support"));
        assert!(!declares_test_only_module(text, "types"));
        assert!(declares_test_only_module(
            "#[cfg(test)] mod test_support;\n",
            "test_support"
        ));
        assert!(!declares_test_only_module(
            "#[cfg(test)] mod test_support;\n",
            "types"
        ));
        let commented = "/// Modules under #[cfg(test)] are test-only.\npub(crate) mod types;\n";
        assert!(!declares_test_only_module(commented, "types"));
        let commented_real = "/// Modules under #[cfg(test)] are test-only.\n#[cfg(test)]\npub(crate) mod test_support;\n";
        assert!(declares_test_only_module(commented_real, "test_support"));
        assert!(!declares_test_only_module(commented_real, "types"));
        let doc_lines = "#[cfg(test)]\n/// First doc line.\n/// Second doc line.\npub(crate) mod planted_probe2;\n";
        assert!(declares_test_only_module(doc_lines, "planted_probe2"));
        assert!(!declares_test_only_module(doc_lines, "types"));
        let attributed = "#[cfg(test)]\n#[allow(dead_code)]\npub(crate) mod planted_probe2;\n";
        assert!(declares_test_only_module(attributed, "planted_probe2"));
        let use_between = "#[cfg(test)]\nuse crate::foo::Bar;\npub(crate) mod planted_probe2;\n";
        assert!(!declares_test_only_module(use_between, "planted_probe2"));
        let shared_line = "#[cfg(test)] use crate::foo::Bar;\npub(crate) mod planted_probe2;\n";
        assert!(!declares_test_only_module(shared_line, "planted_probe2"));
    }

    #[test]
    fn line_names_crate_cli_catches_grouped_and_spaced_paths() {
        assert!(line_names_crate_cli("use crate::cli_remote::RemoteArgs;"));
        assert!(line_names_crate_cli("use crate::cli::Args;"));
        assert!(line_names_crate_cli("use crate::{cli_remote::RemoteArgs};"));
        assert!(line_names_crate_cli("use crate::{cli as c};"));
        assert!(line_names_crate_cli(
            "use crate :: cli_remote :: RemoteArgs;"
        ));
        assert!(line_names_crate_cli("use crate::{other, cli_maintenance};"));
        assert!(line_names_crate_cli("use crate::{self::cli};"));
        assert!(line_names_crate_cli("let x = crate::cli_remote::FOO;"));
        assert!(line_names_crate_cli("use super::cli_remote::RemoteArgs;"));
        assert!(line_names_crate_cli("use super::{cli_maintenance};"));
        assert!(line_names_crate_cli("use geectl::cli_remote::RemoteArgs;"));
        assert!(line_names_crate_cli("use geectl::cli::Args;"));
        assert!(line_names_crate_cli("use geectl::{cli_maintenance};"));
        assert!(line_names_crate_cli("use self::cli::Args;"));
        assert!(line_names_crate_cli("use self::cli_remote::RemoteArgs;"));
        assert!(line_names_crate_cli("use self::{cli_maintenance};"));
        assert!(!line_names_crate_cli("use self::client;"));
        assert!(!line_names_crate_cli("use self::foo::cli;"));
        assert!(!line_names_crate_cli("use crate::foo::cli_remote;"));
        assert!(!line_names_crate_cli("use crate::{foo::cli};"));
        assert!(!line_names_crate_cli("use crate::client;"));
        assert!(!line_names_crate_cli("use crate::clipboard;"));
        assert!(!line_names_crate_cli("use geectl::foo::cli_remote;"));
        assert!(!line_names_crate_cli("use geectl::client;"));
        assert!(!line_names_crate_cli("use geectl::obs::OBS_API_BASE;"));
        assert!(!line_names_crate_cli("let cli = 1;"));
        assert!(!line_names_crate_cli("let s = \"crate::cli\";"));
        assert!(!line_names_crate_cli("// use crate::cli::Args;"));
        assert!(!line_names_crate_cli("/* use crate::cli::Args; */"));
        assert!(!line_names_crate_cli("/** Doc naming crate::cli. */"));
        assert!(!line_names_crate_cli(
            "let s = \"x\"; /* use crate::cli::Args; */"
        ));
        assert!(line_names_crate_changelog(
            "use super::changelog::ValidationReport;"
        ));
        assert!(line_names_crate_gitea("use super::gitea::GiteaClient;"));
    }

    /// Library modules do not import the CLI layer: no non-test
    /// line under `src/` names `crate::cli`, `crate::cli_*`,
    /// `super::cli*`, `geectl::cli*` or `self::cli*`, in any
    /// spelling — a plain path, a grouped import, or a path with
    /// whitespace between its parts. The binary entry points
    /// (`src/main.rs` and `src/bin/`) and the CLI layer itself
    /// are outside the pin.
    #[test]
    fn library_modules_do_not_import_cli_outside_tests() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        files.sort();
        let mut offenders = Vec::new();
        for file in files {
            let is_cli_or_main = file.file_name().is_some_and(|name| {
                name.to_str().is_some_and(|name| {
                    name == "main.rs" || name == "cli.rs" || name.starts_with("cli_")
                })
            });
            let is_bin = file.strip_prefix(&root).is_ok_and(|rel| {
                rel.components()
                    .next()
                    .is_some_and(|first| first.as_os_str() == "bin")
            });
            if is_cli_or_main || is_bin || is_test_only_module(&file) {
                continue;
            }
            let text = fs::read_to_string(&file).expect("library source reads");
            let test_ranges = test_module_ranges(&text);
            for (index, line) in logical_lines(&text) {
                let in_test = test_ranges
                    .iter()
                    .any(|(start, end)| index >= *start && index <= *end);
                if !in_test && line_names_crate_cli(&line) {
                    offenders.push(format!("{}:{}: {}", file.display(), index + 1, line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "non-test library lines name the CLI layer:\n{}",
            offenders.join("\n")
        );
    }

    /// Environment access, child commands, and thread spawns go
    /// through `crate::env`, so a test pin reaches every read:
    /// no library line outside `src/env.rs` reads the process
    /// environment or the temporary directory directly, builds
    /// a process command, or spawns a thread unwrapped. The
    /// binary entry points (`src/main.rs` and `src/bin/`) read
    /// argv and their startup variables directly and are
    /// outside the pin.
    #[test]
    fn library_env_access_goes_through_crate_env() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        files.sort();
        let mut offenders = Vec::new();
        for file in files {
            let is_entry = file
                .strip_prefix(&root)
                .is_ok_and(|rel| rel == Path::new("main.rs") || rel == Path::new("env.rs"));
            let is_bin = file.strip_prefix(&root).is_ok_and(|rel| {
                rel.components()
                    .next()
                    .is_some_and(|first| first.as_os_str() == "bin")
            });
            if is_entry || is_bin {
                continue;
            }
            let text = fs::read_to_string(&file).expect("library source reads");
            let mut builder_chain = false;
            for (index, line) in logical_lines(&text) {
                if line_bypasses_crate_env(&line, builder_chain) {
                    offenders.push(format!("{}:{}: {}", file.display(), index + 1, line.trim()));
                }
                builder_chain = builder_chain_open_after(&line, builder_chain);
            }
        }
        assert!(
            offenders.is_empty(),
            "library lines bypass crate::env:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn env_bypass_scan_catches_aliased_and_chained_shapes() {
        for line in [
            "let v = std::env::var(\"X\");",
            "let v = env::var(\"X\");",
            "let v = env::var_os(\"X\");",
            "let v = env::vars();",
            "let v = env::vars_os();",
            "env::set_var(\"X\", \"y\");",
            "env::remove_var(\"X\");",
            "let d = env::temp_dir();",
            "let d = env::home_dir();",
            "use std::env as e;",
            "use crate::env as e;",
            "use std::env::{var, temp_dir};",
            "use std::env::var as read_var;",
            "thread::spawn(|| {});",
            "use std::thread as t;",
            "use std::thread::{spawn};",
            "use std::env::*;",
            "use std::thread::*;",
            "std::thread::Builder::new().spawn(|| {});",
            "Builder::new().spawn(|| {});",
            "fn d(s: &Scope) { s.spawn(|| {}); }",
            "b.spawn(|| {});",
            "builder.spawn_scoped(scope, || {});",
            "x.spawn_scoped(scope, || {});",
            "let c = clap::Command::new(\"x\"); let p = std::process::Command::new(\"git\");",
            "use std::process::Command as Cmd;",
            "use std::process::{Child, Command as Cmd};",
            "scope.spawn(|| {});",
        ] {
            assert!(line_bypasses_crate_env(line, false), "missed: {line}");
        }
        // A builder expression split across lines: the chained
        // spawn line counts while the chain is open.
        assert!(builder_chain_open_after(
            "std::thread::Builder::new()",
            false
        ));
        assert!(builder_chain_open_after("    .name(\"w\".into())", true));
        assert!(line_bypasses_crate_env("    .spawn(|| {})", true));
        assert!(!builder_chain_open_after("    .spawn(|| {});", true));
    }

    #[test]
    fn env_bypass_scan_leaves_wrapped_and_unrelated_shapes() {
        for line in [
            "let v = crate::env::var(\"X\");",
            "let d = crate::env::temp_dir();",
            "crate::env::spawn_thread(|| {});",
            "crate::env::spawn_scoped(scope, || {});",
            "crate::env::spawn_with_builder(std::thread::Builder::new(), || {});",
            "let c = clap::Command::new(\"build\");",
            "std::thread::sleep(d);",
            "std::thread::scope(|scope| { crate::env::spawn_scoped(scope, f); });",
            "let a = std::env::consts::ARCH;",
            "let d = std::env::current_dir();",
            "for p in std::env::split_paths(&path) {}",
            "let mut child = cmd.spawn()?;",
            "let mut child = git_cmd.spawn()?;",
            "    .spawn()",
            "crate::env::command(\"git\").spawn()",
            "use std::process::Command;",
            "use std::process::{Child, Stdio};",
            "cmd: &mut Command,",
            "tempfile::Builder::new().tempdir()",
            "UrlBuilder::new(base)",
            "use std::env::consts;",
        ] {
            assert!(!line_bypasses_crate_env(line, false), "flagged: {line}");
        }
        assert!(!line_bypasses_crate_env("    .spawn()", false));
    }
}
