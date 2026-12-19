//! Shared helpers for the architecture pin tests: the file
//! scan (string and comment stripping, tokenising, logical lines
//! and test module ranges), the import predicates the pins run
//! over it, and the `syn` syntax-tree scan behind the
//! `crate::env` seam pin. The architecture pins — the
//! `changelog` and `gitea` pins in `obs`, and the CLI and env
//! pins in the tests below — share this one implementation
//! instead of each keeping a private copy.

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

/// The `std::env` functions that read or write the process
/// environment or resolve the temporary directory: the reads
/// `crate::env` wraps.
const ENV_BANNED_FNS: &[&str] = &[
    "var",
    "var_os",
    "vars",
    "vars_os",
    "set_var",
    "remove_var",
    "temp_dir",
    "home_dir",
];

/// Receiver names that count as a child command for `.spawn(`
/// even when nothing in the file types or builds them as one.
const COMMAND_RECEIVER_NAMES: &[&str] = &["cmd", "command", "git_cmd"];

/// The lines of one library source file that bypass
/// `crate::env`, as (1-based line, shape) pairs: a direct
/// process-environment or temporary-directory read, a process
/// command built outside `crate::env::command`, or a thread
/// spawned outside the `crate::env` spawn wrappers. The file
/// is parsed with `syn` and the scan runs over the syntax
/// tree, so grouped, nested and renamed imports, type
/// aliases, function pointers, UFCS calls and grouped
/// (parenthesised or block) receivers read the same as
/// the plain shapes; macro bodies are scanned as token
/// streams for the same shapes.
///
/// The scan is the early check under `cargo test`, not the
/// enforcement: a syntax scan cannot resolve every alias,
/// binding form, or macro fragment to its definition.
/// Enforcement is clippy's `disallowed_methods`
/// (`clippy.toml`), which resolves compiled code to the
/// banned definitions through aliases, associated types,
/// re-exports, macro expansion, and included files; the CI
/// clippy legs compile the library for Linux, macOS, and
/// Windows with all targets, and code under one of those
/// platforms' `cfg`s is checked by the leg that compiles
/// it. The scan itself is cfg-blind: it flags the plain
/// shapes, macro fragments composing the seam path (either
/// segment, or both, as a fragment, and a grouped
/// fragment receiver), and silencing allows under any
/// `cfg`, including one no leg compiles. A macro defined
/// outside the scanned file and invoked with a seam
/// fragment under such a `cfg`, and a dependency reading
/// the environment inside its own code, are outside both
/// checks. An allow or expect covering the lint
/// (`disallowed_*`, `clippy::all`, `warnings`) in library
/// code — outer, inner, behind a `cfg_attr`,
/// macro-generated, or fragment-composed in its level or
/// lint name — is itself a bypass here, so the lint cannot
/// be silenced outside `src/env.rs`; `include!` and
/// `#[path]` / `cfg_attr(path)` redirections count too,
/// since the files they pull in sit outside the scanned
/// tree.
///
/// A `.spawn(` receiver counts as a child command only when
/// it provably is one: a `crate::env::command` chain, a
/// binding or field typed or built as a process command, or a
/// receiver named exactly `cmd`, `command` or `git_cmd` (a
/// thread builder reaching one of those exact names as an
/// untyped parameter is the recorded limit of the name rule).
/// Renaming `env`, `thread`, `Command`, `Builder` or `Scope`
/// on import counts as a bypass: the renamed uses are not
/// recognisable as the seam. `super::` and `self::` do not
/// prove the seam either — a parent module can re-export
/// `std::env` — so only `crate::env` (or `geectl::env`)
/// reads as wrapped.
pub fn env_bypass_offenders(text: &str) -> Result<Vec<(usize, String)>, syn::Error> {
    use syn::visit::Visit;

    let file = syn::parse_file(text)?;
    let mut kinds = ReceiverKinds::default();
    // Binding kinds propagate through `let` chains, so collect
    // until the sets stop growing.
    loop {
        let before = kinds.len();
        CollectReceiverKinds { kinds: &mut kinds }.visit_file(&file);
        if kinds.len() == before {
            break;
        }
    }
    let mut scan = EnvBypassScan {
        kinds: &kinds,
        offenders: Vec::new(),
    };
    scan.visit_file(&file);
    let mut offenders = scan.offenders;
    offenders.sort();
    offenders.dedup();
    Ok(offenders)
}

/// True when the segments before `at` name this crate:
/// `crate::env::var` is the seam; `std::env::var`, a bare
/// `env::var`, and `super::env::var` bypass it, since a
/// parent module can re-export `std::env`.
fn crate_prefixed(segments: &[String], at: usize) -> bool {
    at > 0
        && segments[..at]
            .iter()
            .all(|segment| matches!(segment.as_str(), "crate" | "geectl"))
}

/// The bypass a path names, if any: an environment read, a
/// thread spawn, a process command construction, or a UFCS
/// thread spawn.
fn path_bypass(segments: &[String]) -> Option<String> {
    for (at, segment) in segments.iter().enumerate() {
        let next = segments.get(at + 1).map(String::as_str);
        if segment == "try_from_env" {
            return Some(segments.join("::"));
        }
        if segment == "env"
            && !crate_prefixed(segments, at)
            && next.is_some_and(|next| ENV_BANNED_FNS.contains(&next))
        {
            return Some(segments.join("::"));
        }
        if segment == "thread" && !crate_prefixed(segments, at) && next == Some("spawn") {
            return Some(segments.join("::"));
        }
    }
    let (last, prev) = match segments.split_last() {
        Some((last, rest)) => (last.as_str(), rest.last().map(String::as_str)),
        None => return None,
    };
    let before_prev = segments
        .len()
        .checked_sub(3)
        .and_then(|at| segments.get(at))
        .map(String::as_str);
    let bypass = match (prev, last) {
        (Some("Command"), "new") => before_prev != Some("clap"),
        (Some("Builder" | "Scope"), "spawn" | "spawn_scoped") => true,
        (Some(prev), "spawn_scoped") => prev != "env",
        _ => false,
    };
    bypass.then(|| segments.join("::"))
}

/// The bypass a `use` leaf names, if any: the leaf path
/// itself, a glob over `env`/`thread`, or a rename of a seam
/// name.
fn use_leaf_bypass(segments: &[String], rename: Option<&str>, glob: bool) -> Option<String> {
    // A `self` leaf names its parent: `std::env::{self as e}`
    // renames `env`.
    let effective = match segments.split_last() {
        Some((last, rest)) if last == "self" && !rest.is_empty() => rest,
        _ => segments,
    };
    let last = effective.last().map(String::as_str)?;
    if glob {
        let seam_module =
            matches!(last, "env" | "thread") && !crate_prefixed(effective, effective.len() - 1);
        return seam_module.then(|| format!("{}::*", segments.join("::")));
    }
    if let Some(shape) = path_bypass(segments) {
        return Some(shape);
    }
    if let Some(rename) = rename
        && matches!(last, "env" | "thread" | "Command" | "Builder" | "Scope")
    {
        return Some(format!("{} as {rename}", segments.join("::")));
    }
    None
}

/// One `use` tree expanded to its leaves: each leaf is its
/// full path segments, its rename if any, whether it is a
/// glob, and the line its last segment sits on.
fn expand_use_tree(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    leaves: &mut Vec<(Vec<String>, Option<String>, bool, usize)>,
) {
    match tree {
        syn::UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            expand_use_tree(&path.tree, prefix, leaves);
            prefix.pop();
        }
        syn::UseTree::Name(name) => {
            let mut segments = prefix.clone();
            segments.push(name.ident.to_string());
            leaves.push((segments, None, false, name.ident.span().start().line));
        }
        syn::UseTree::Rename(rename) => {
            let mut segments = prefix.clone();
            segments.push(rename.ident.to_string());
            leaves.push((
                segments,
                Some(rename.rename.to_string()),
                false,
                rename.ident.span().start().line,
            ));
        }
        syn::UseTree::Glob(glob) => {
            leaves.push((
                prefix.clone(),
                None,
                true,
                glob.star_token.span.start().line,
            ));
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                expand_use_tree(item, prefix, leaves);
            }
        }
    }
}

/// Whether a binding or field is a process command or a
/// thread builder/scope, as far as the file itself shows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiverKind {
    Command,
    Thread,
}

/// The receiver kinds one file shows: binding names and field
/// names typed or built as a process command or a thread
/// builder/scope.
#[derive(Default)]
struct ReceiverKinds {
    command: std::collections::HashSet<String>,
    thread: std::collections::HashSet<String>,
    command_fields: std::collections::HashSet<String>,
    thread_fields: std::collections::HashSet<String>,
}

impl ReceiverKinds {
    fn len(&self) -> usize {
        self.command.len()
            + self.thread.len()
            + self.command_fields.len()
            + self.thread_fields.len()
    }

    fn insert(&mut self, name: String, kind: ReceiverKind) {
        match kind {
            ReceiverKind::Command => {
                self.command.insert(name);
            }
            ReceiverKind::Thread => {
                self.thread.insert(name);
            }
        }
    }

    fn insert_field(&mut self, name: String, kind: ReceiverKind) {
        match kind {
            ReceiverKind::Command => {
                self.command_fields.insert(name);
            }
            ReceiverKind::Thread => {
                self.thread_fields.insert(name);
            }
        }
    }
}

/// The kind a type names, if it names one: a process
/// `Command` (not clap's) or a thread `Builder`/`Scope`.
fn type_kind(ty: &syn::Type) -> Option<ReceiverKind> {
    match ty {
        syn::Type::Reference(reference) => type_kind(&reference.elem),
        syn::Type::Paren(paren) => type_kind(&paren.elem),
        syn::Type::Group(group) => type_kind(&group.elem),
        syn::Type::Path(path) => {
            let segments: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            let (last, prev) = match segments.split_last() {
                Some((last, rest)) => (last.as_str(), rest.last().map(String::as_str)),
                None => return None,
            };
            match last {
                "Command" if prev != Some("clap") => Some(ReceiverKind::Command),
                "Builder" | "Scope" => Some(ReceiverKind::Thread),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The segments of a call's function path, when the function
/// is a plain path.
fn call_path_segments(expr: &syn::Expr) -> Option<Vec<String>> {
    let syn::Expr::Call(call) = expr else {
        return None;
    };
    let syn::Expr::Path(path) = &*call.func else {
        return None;
    };
    Some(
        path.path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect(),
    )
}

/// True when a call builds a child command through the seam:
/// `crate::env::command(...)` in any crate-prefixed spelling.
fn is_env_command_call(expr: &syn::Expr) -> bool {
    let Some(segments) = call_path_segments(expr) else {
        return false;
    };
    segments.len() >= 3
        && segments[segments.len() - 2] == "env"
        && segments[segments.len() - 1] == "command"
        && crate_prefixed(&segments, segments.len() - 2)
}

/// True when a call is `Command::new(...)` outside clap: the
/// path itself is the bypass, so a chained `.spawn(` on it
/// is not reported twice.
fn is_command_new_call(expr: &syn::Expr) -> bool {
    let Some(segments) = call_path_segments(expr) else {
        return false;
    };
    let (last, prev) = match segments.split_last() {
        Some((last, rest)) => (last.as_str(), rest.last().map(String::as_str)),
        None => return false,
    };
    let before_prev = segments
        .len()
        .checked_sub(3)
        .and_then(|at| segments.get(at))
        .map(String::as_str);
    last == "new" && prev == Some("Command") && before_prev != Some("clap")
}

/// The tail expression a block evaluates to, when its
/// last statement is an expression with no semicolon.
fn block_tail_expr(block: &syn::Block) -> Option<&syn::Expr> {
    match block.stmts.last() {
        Some(syn::Stmt::Expr(expr, None)) => Some(expr),
        _ => None,
    }
}

/// The kind an initializer expression builds, if the file
/// shows it: a seam command, a `Command::new`, a thread
/// builder, or a chain or binding of one of those.
fn expr_kind(expr: &syn::Expr, kinds: &ReceiverKinds) -> Option<ReceiverKind> {
    match expr {
        syn::Expr::Paren(paren) => expr_kind(&paren.expr, kinds),
        syn::Expr::Group(group) => expr_kind(&group.expr, kinds),
        syn::Expr::Block(block) => {
            block_tail_expr(&block.block).and_then(|tail| expr_kind(tail, kinds))
        }
        syn::Expr::Unsafe(unsafe_expr) => {
            block_tail_expr(&unsafe_expr.block).and_then(|tail| expr_kind(tail, kinds))
        }
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            expr_kind(&unary.expr, kinds)
        }
        syn::Expr::Reference(reference) => expr_kind(&reference.expr, kinds),
        syn::Expr::MethodCall(call) => expr_kind(&call.receiver, kinds),
        syn::Expr::Call(_) => {
            if is_env_command_call(expr) || is_command_new_call(expr) {
                return Some(ReceiverKind::Command);
            }
            let segments = call_path_segments(expr)?;
            let (last, prev) = match segments.split_last() {
                Some((last, rest)) => (last.as_str(), rest.last().map(String::as_str)),
                None => return None,
            };
            if last == "new" && prev == Some("Builder") {
                return Some(ReceiverKind::Thread);
            }
            None
        }
        syn::Expr::Path(path) if path.path.segments.len() == 1 => {
            let name = path.path.segments[0].ident.to_string();
            if kinds.thread.contains(&name) {
                Some(ReceiverKind::Thread)
            } else if kinds.command.contains(&name) {
                Some(ReceiverKind::Command)
            } else {
                None
            }
        }
        syn::Expr::Field(field) => {
            let syn::Member::Named(name) = &field.member else {
                return None;
            };
            let name = name.to_string();
            if kinds.thread_fields.contains(&name) {
                Some(ReceiverKind::Thread)
            } else if kinds.command_fields.contains(&name) {
                Some(ReceiverKind::Command)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The binding names a pattern introduces.
fn pat_idents(pat: &syn::Pat, names: &mut Vec<String>) {
    match pat {
        syn::Pat::Ident(ident) => names.push(ident.ident.to_string()),
        syn::Pat::Tuple(tuple) => {
            for elem in &tuple.elems {
                pat_idents(elem, names);
            }
        }
        syn::Pat::TupleStruct(tuple) => {
            for elem in &tuple.elems {
                pat_idents(elem, names);
            }
        }
        syn::Pat::Struct(struct_pat) => {
            for field in &struct_pat.fields {
                pat_idents(&field.pat, names);
            }
        }
        syn::Pat::Or(or) => {
            for case in &or.cases {
                pat_idents(case, names);
            }
        }
        syn::Pat::Reference(reference) => pat_idents(&reference.pat, names),
        syn::Pat::Type(typed) => pat_idents(&typed.pat, names),
        syn::Pat::Slice(slice) => {
            for elem in &slice.elems {
                pat_idents(elem, names);
            }
        }
        syn::Pat::Paren(paren) => pat_idents(&paren.pat, names),
        _ => {}
    }
}

/// Collects the receiver kinds a file shows.
struct CollectReceiverKinds<'a> {
    kinds: &'a mut ReceiverKinds,
}

impl syn::visit::Visit<'_> for CollectReceiverKinds<'_> {
    fn visit_pat_type(&mut self, node: &syn::PatType) {
        if let Some(kind) = type_kind(&node.ty) {
            let mut names = Vec::new();
            pat_idents(&node.pat, &mut names);
            for name in names {
                self.kinds.insert(name, kind);
            }
        }
        syn::visit::visit_pat_type(self, node);
    }

    fn visit_local(&mut self, node: &syn::Local) {
        // A typed binding is collected by `visit_pat_type`;
        // an untyped one takes the kind of its initializer.
        if !matches!(node.pat, syn::Pat::Type(_))
            && let Some(init) = &node.init
            && let Some(kind) = expr_kind(&init.expr, self.kinds)
        {
            let mut names = Vec::new();
            pat_idents(&node.pat, &mut names);
            for name in names {
                self.kinds.insert(name, kind);
            }
        }
        syn::visit::visit_local(self, node);
    }

    fn visit_field(&mut self, node: &syn::Field) {
        if let Some(name) = &node.ident
            && let Some(kind) = type_kind(&node.ty)
        {
            self.kinds.insert_field(name.to_string(), kind);
        }
        syn::visit::visit_field(self, node);
    }
}

/// True when a `.spawn(` receiver provably is a child
/// command: a seam command chain, a binding or field the
/// file types or builds as a command, or an exact
/// `cmd`/`command`/`git_cmd` name the file does not show as
/// a thread builder/scope.
fn receiver_is_command(expr: &syn::Expr, kinds: &ReceiverKinds) -> bool {
    match expr {
        syn::Expr::Paren(paren) => receiver_is_command(&paren.expr, kinds),
        syn::Expr::Group(group) => receiver_is_command(&group.expr, kinds),
        syn::Expr::Block(block) => {
            block_tail_expr(&block.block).is_some_and(|tail| receiver_is_command(tail, kinds))
        }
        syn::Expr::Unsafe(unsafe_expr) => {
            block_tail_expr(&unsafe_expr.block).is_some_and(|tail| receiver_is_command(tail, kinds))
        }
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            receiver_is_command(&unary.expr, kinds)
        }
        syn::Expr::Reference(reference) => receiver_is_command(&reference.expr, kinds),
        syn::Expr::MethodCall(call) => receiver_is_command(&call.receiver, kinds),
        syn::Expr::Call(_) => is_env_command_call(expr),
        syn::Expr::Path(path) if path.path.segments.len() == 1 => {
            let name = path.path.segments[0].ident.to_string();
            !kinds.thread.contains(&name)
                && (kinds.command.contains(&name)
                    || COMMAND_RECEIVER_NAMES.contains(&name.as_str()))
        }
        syn::Expr::Field(field) => {
            let syn::Member::Named(name) = &field.member else {
                return false;
            };
            let name = name.to_string();
            !kinds.thread_fields.contains(&name)
                && (kinds.command_fields.contains(&name)
                    || COMMAND_RECEIVER_NAMES.contains(&name.as_str()))
        }
        _ => false,
    }
}

/// True when a `.spawn(` receiver chain roots at
/// `Command::new(...)`, whose path is already the bypass.
fn receiver_roots_at_command_new(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Paren(paren) => receiver_roots_at_command_new(&paren.expr),
        syn::Expr::Group(group) => receiver_roots_at_command_new(&group.expr),
        syn::Expr::Block(block) => {
            block_tail_expr(&block.block).is_some_and(receiver_roots_at_command_new)
        }
        syn::Expr::Unsafe(unsafe_expr) => {
            block_tail_expr(&unsafe_expr.block).is_some_and(receiver_roots_at_command_new)
        }
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            receiver_roots_at_command_new(&unary.expr)
        }
        syn::Expr::Reference(reference) => receiver_roots_at_command_new(&reference.expr),
        syn::Expr::MethodCall(call) => receiver_roots_at_command_new(&call.receiver),
        syn::Expr::Call(_) => is_command_new_call(expr),
        _ => false,
    }
}

/// One flattened macro-body token: an identifier with its
/// line, a punctuation character, or anything else (a
/// literal or a group boundary).
enum MacroToken {
    Ident(String, usize),
    Punct(char),
    /// A group opening, with its delimiter (`(`, `[`, `{`,
    /// or a space for a none-delimited group).
    Open(char),
    Close,
    Other,
}

fn flatten_macro_tokens(stream: &proc_macro2::TokenStream, tokens: &mut Vec<MacroToken>) {
    for token in stream.clone() {
        match token {
            proc_macro2::TokenTree::Ident(ident) => {
                tokens.push(MacroToken::Ident(
                    ident.to_string(),
                    ident.span().start().line,
                ));
            }
            proc_macro2::TokenTree::Punct(punct) => {
                tokens.push(MacroToken::Punct(punct.as_char()));
            }
            proc_macro2::TokenTree::Group(group) => {
                let delimiter = match group.delimiter() {
                    proc_macro2::Delimiter::Parenthesis => '(',
                    proc_macro2::Delimiter::Bracket => '[',
                    proc_macro2::Delimiter::Brace => '{',
                    proc_macro2::Delimiter::None => ' ',
                };
                tokens.push(MacroToken::Open(delimiter));
                flatten_macro_tokens(&group.stream(), tokens);
                tokens.push(MacroToken::Close);
            }
            proc_macro2::TokenTree::Literal(_) => tokens.push(MacroToken::Other),
        }
    }
}

/// True for a lint name whose allow silences the clippy seam
/// lint: the lint itself, any `disallowed_*` lint, or a
/// group covering it (`all`, `warnings`).
fn silencing_lint(name: &str) -> bool {
    matches!(name, "all" | "warnings") || name.starts_with("disallowed_")
}

/// The silencing allows a token stream names, as (line,
/// shape) pairs: an `allow`/`expect` group covering a
/// silencing lint, wherever it sits — behind a `cfg_attr`,
/// or generated by a macro body. A fragment composing the
/// allow counts the same: the lint name can be a fragment
/// (`#[allow($l)]`, `#[allow(clippy::$l)]`), and in
/// attribute position the level can be one too
/// (`#[$a(warnings)]`, `#[$a($l)]`, behind a `cfg_attr`
/// the same), since the invocation can fill either with
/// the silencing spelling.
fn silencing_allows(tokens: &[MacroToken]) -> Vec<(usize, String)> {
    // The lint list of the group opening at `open`: a
    // silencing lint name in it, or a fragment that can be
    // filled with one. The list runs to the group's closing
    // boundary (a literal, such as a `reason`, ends it the
    // same way).
    let lint_list = |open: usize| -> Option<String> {
        for (offset, inner) in tokens[open + 1..].iter().enumerate() {
            match inner {
                MacroToken::Ident(name, _) if silencing_lint(name) => {
                    return Some(name.clone());
                }
                MacroToken::Punct('$')
                    if matches!(tokens.get(open + 2 + offset), Some(MacroToken::Ident(..))) =>
                {
                    return Some("$..".to_string());
                }
                MacroToken::Close | MacroToken::Other => break,
                _ => {}
            }
        }
        None
    };
    let mut offenders = Vec::new();
    // Group kinds enclosing each position: an attribute
    // bracket, or a `cfg_attr` group, is where a fragment
    // level composes an attribute.
    let mut groups: Vec<&str> = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        match token {
            MacroToken::Open(delimiter) => {
                let kind = if *delimiter == '[' {
                    "attribute"
                } else if at > 0
                    && matches!(&tokens[at - 1], MacroToken::Ident(name, _) if name == "cfg_attr")
                {
                    "cfg_attr"
                } else {
                    ""
                };
                groups.push(kind);
                continue;
            }
            MacroToken::Close => {
                groups.pop();
                continue;
            }
            _ => {}
        }
        let MacroToken::Ident(level, line) = token else {
            continue;
        };
        if matches!(level.as_str(), "allow" | "expect")
            && matches!(tokens.get(at + 1), Some(MacroToken::Open('(')))
            && let Some(lint) = lint_list(at + 1)
        {
            offenders.push((*line, format!("{level}({lint})")));
            continue;
        }
        // A fragment level in attribute position:
        // `#[$a(warnings)]`, or behind a `cfg_attr` comma.
        let fragment_level = at > 0
            && matches!(tokens.get(at - 1), Some(MacroToken::Punct('$')))
            && matches!(tokens.get(at + 1), Some(MacroToken::Open('(')))
            && matches!(groups.last(), Some(&("attribute" | "cfg_attr")));
        if fragment_level && let Some(lint) = lint_list(at + 1) {
            offenders.push((*line, format!("$..({lint})")));
        }
    }
    offenders
}

/// The length of an attribute prefix (`#[...]` or
/// `#![...]`) at the start of `tokens`, or 0 when the
/// tokens do not start with one. Nested groups inside
/// the attribute bracket count toward its close.
fn attribute_prefix_len(tokens: &[MacroToken]) -> usize {
    let bracket = match tokens {
        [MacroToken::Punct('#'), MacroToken::Open('['), ..] => 1,
        [
            MacroToken::Punct('#'),
            MacroToken::Punct('!'),
            MacroToken::Open('['),
            ..,
        ] => 2,
        _ => return 0,
    };
    let mut depth = 0usize;
    for (offset, token) in tokens[bracket..].iter().enumerate() {
        match token {
            MacroToken::Open(_) => depth += 1,
            MacroToken::Close => {
                depth -= 1;
                if depth == 0 {
                    return bracket + offset + 1;
                }
            }
            _ => {}
        }
    }
    0
}

/// True when the group opening at `open` is a call or
/// macro argument list: a callable expression directly
/// precedes it (a name, a path or turbofish call, a macro
/// `!`, a grouped or indexed callable, a tuple field).
/// For a brace group that is what separates macro
/// arguments (`make_cmd!{$b}`, `make_cmd{$b}`) from a
/// block receiver (`{ $b }.spawn()`). A keyword
/// introducing the grouped expression
/// (`return ($b).spawn()`, `unsafe { $b }.spawn()`), a
/// bare `!` negation, and an attribute bracket
/// (`#[cfg(unix)] { $b }.spawn()`) do not make it one;
/// an index group (`cmds[0]($b)`) does.
fn group_is_call_arguments(tokens: &[MacroToken], open: usize) -> bool {
    // A turbofish call (`make_cmd::<_>($b)`): the `<`
    // matching the `>` before the group follows a `::`.
    // An arrow `->` and groups inside the turbofish do
    // not count as angle brackets.
    let turbofish_before = |close_angle: usize| {
        let mut angle = 0usize;
        let mut group = 0usize;
        for back in (0..=close_angle).rev() {
            match tokens.get(back) {
                Some(MacroToken::Close) => group += 1,
                Some(MacroToken::Open(_)) => {
                    if group == 0 {
                        return false;
                    }
                    group -= 1;
                }
                Some(MacroToken::Punct('>')) if group == 0 => {
                    if back > 0 && matches!(tokens.get(back - 1), Some(MacroToken::Punct('-'))) {
                        continue;
                    }
                    angle += 1;
                }
                Some(MacroToken::Punct('<')) if group == 0 => {
                    if angle == 0 {
                        return false;
                    }
                    angle -= 1;
                    if angle == 0 {
                        return back >= 2
                            && matches!(tokens.get(back - 1), Some(MacroToken::Punct(':')))
                            && matches!(tokens.get(back - 2), Some(MacroToken::Punct(':')));
                    }
                }
                _ => {}
            }
        }
        false
    };
    // An attribute bracket close (`#[cfg(unix)] { $b }`)
    // is not a callable; an index close (`cmds[0]($b)`)
    // is. The matching open tells them apart.
    let attribute_close = |close: usize| {
        let mut depth = 0usize;
        for back in (0..=close).rev() {
            match tokens.get(back) {
                Some(MacroToken::Close) => depth += 1,
                Some(MacroToken::Open('[')) => {
                    depth -= 1;
                    if depth == 0 {
                        return (back > 0
                            && matches!(tokens.get(back - 1), Some(MacroToken::Punct('#'))))
                            || (back >= 2
                                && matches!(tokens.get(back - 1), Some(MacroToken::Punct('!')))
                                && matches!(tokens.get(back - 2), Some(MacroToken::Punct('#'))));
                    }
                }
                Some(MacroToken::Open(_)) => {
                    depth -= 1;
                    if depth == 0 {
                        return false;
                    }
                }
                _ => {}
            }
        }
        false
    };
    let callable_name = |at: usize| match tokens.get(at) {
        Some(MacroToken::Ident(name, _)) => !matches!(
            name.as_str(),
            "return"
                | "if"
                | "while"
                | "match"
                | "for"
                | "in"
                | "break"
                | "else"
                | "unsafe"
                | "async"
                | "move"
                | "const"
                | "loop"
        ),
        Some(MacroToken::Close) => !attribute_close(at),
        Some(MacroToken::Punct('>')) => turbofish_before(at),
        _ => false,
    };
    if open == 0 {
        return false;
    }
    match tokens.get(open - 1) {
        Some(MacroToken::Punct('!')) => open >= 2 && callable_name(open - 2),
        // A tuple field callable (`t.0($b)`).
        Some(MacroToken::Other) => {
            open >= 2 && matches!(tokens.get(open - 2), Some(MacroToken::Punct('.')))
        }
        _ => callable_name(open - 1),
    }
}

/// The bypasses a macro body names, scanned as a token
/// stream for the same shapes the syntax tree scan catches:
/// environment reads, thread spawns, command construction,
/// a silencing allow, and `.spawn(` on a receiver that is
/// not a known command name. A fragment composing the seam
/// path (`$m::var`, `$t::spawn`, `$c::new`, `$cmd.spawn()`)
/// counts: the fragment can be filled with the seam type at
/// the invocation site, which this file may not show. So
/// do both segments as fragments (`$a::$b`), a seam head
/// with a fragment tail (`env::$b`, `Command::$b`), a
/// fragment method call (`$b.$m()`, with a turbofish
/// `$b.$m::<_, _>()`), and a grouped simple receiver
/// (`($b).spawn()`, `(&b).spawn()`, `(&mut $b).spawn()`,
/// `{ $b }.spawn()`, `({ $b }).spawn()`,
/// `{ unsafe { $b } }.spawn()`, `{ 'a: { $b } }.spawn()`,
/// `{ #[cfg(unix)] $b }.spawn()`,
/// `#[cfg(unix)] { $b }.spawn()`),
/// which reads the same as the plain receiver. A
/// `.spawn(` on a chained receiver reads as a group boundary
/// before the dot and is left alone here: the chain root is
/// not visible in the token stream, and clippy resolves the
/// compiled receiver. A call argument list
/// (`make_cmd($b).spawn()`) and an index group
/// (`cmds[$b].spawn()`) are chained receivers of that
/// kind, not grouped receivers; a brace group after a
/// macro `!` or a callable name is macro arguments of
/// that kind, not a block receiver.
fn macro_bypasses(
    stream: &proc_macro2::TokenStream,
    kinds: &ReceiverKinds,
) -> Vec<(usize, String)> {
    let mut tokens = Vec::new();
    flatten_macro_tokens(stream, &mut tokens);
    let ident_at = |at: usize| -> Option<(&str, usize)> {
        match tokens.get(at) {
            Some(MacroToken::Ident(name, line)) => Some((name.as_str(), *line)),
            _ => None,
        }
    };
    let punct_at =
        |at: usize, want: char| matches!(tokens.get(at), Some(MacroToken::Punct(c)) if *c == want);
    let crate_before = |at: usize| {
        at >= 3
            && matches!(ident_at(at - 3), Some(("crate" | "geectl", _)))
            && punct_at(at - 2, ':')
            && punct_at(at - 1, ':')
    };
    let mut offenders = silencing_allows(&tokens);
    for at in 0..tokens.len() {
        let Some((name, line)) = ident_at(at) else {
            continue;
        };
        let path_shape = |last: &str| format!("{name}::{last}");
        if name == "try_from_env" {
            offenders.push((line, name.to_string()));
        }
        // A fragment receiver: `$m::var`, `$t::spawn`,
        // `$c::new`. The matcher `$m:ident` has one colon
        // and does not match.
        if at > 0
            && punct_at(at - 1, '$')
            && punct_at(at + 1, ':')
            && punct_at(at + 2, ':')
            && let Some((next, _)) = ident_at(at + 3)
            && (ENV_BANNED_FNS.contains(&next) || matches!(next, "spawn" | "spawn_scoped" | "new"))
        {
            offenders.push((line, format!("$..::{next}")));
        }
        // Both path segments as fragments (`$a::$b`): the
        // invocation can fill them with `env::var`,
        // `thread::spawn`, or `Command::new`.
        if at > 0
            && punct_at(at - 1, '$')
            && punct_at(at + 1, ':')
            && punct_at(at + 2, ':')
            && punct_at(at + 3, '$')
            && ident_at(at + 4).is_some()
        {
            offenders.push((line, "$..::$..".to_string()));
        }
        // A seam head with a fragment tail (`env::$b`): the
        // fragment can be filled with the banned function.
        // `crate::env::$b` fills a seam wrapper instead, and
        // `clap::Command::$b` / `tempfile::Builder::$b` are
        // not seam types.
        if matches!(name, "env" | "thread" | "Command" | "Builder" | "Scope")
            && punct_at(at + 1, ':')
            && punct_at(at + 2, ':')
            && punct_at(at + 3, '$')
            && ident_at(at + 4).is_some()
        {
            let before = if at >= 3 && punct_at(at - 2, ':') && punct_at(at - 1, ':') {
                ident_at(at - 3).map(|(prev, _)| prev)
            } else {
                None
            };
            let wrapped = matches!(
                (name, before),
                ("env" | "thread", Some("crate" | "geectl"))
                    | ("Command", Some("clap"))
                    | ("Builder", Some("tempfile"))
            );
            if !wrapped {
                offenders.push((line, format!("{name}::$..")));
            }
        }
        // A fragment method call (`$b.$m()`, `($b).$m()`,
        // with a turbofish `$b.$m::<_, _>()`): the fragment
        // can be filled with `spawn`. The turbofish runs to
        // its closing `>` at the same group depth, so a
        // nested generic, an `Fn() -> _` arrow, and a
        // braced const argument do not end it early; the
        // call parens must follow it.
        if at >= 2 && punct_at(at - 1, '$') && punct_at(at - 2, '.') {
            let call_at = if matches!(tokens.get(at + 1), Some(MacroToken::Open('('))) {
                Some(at + 1)
            } else if punct_at(at + 1, ':') && punct_at(at + 2, ':') && punct_at(at + 3, '<') {
                let mut angle = 0usize;
                let mut group = 0usize;
                let mut scan = at + 3;
                let mut found = None;
                while scan < tokens.len() {
                    match tokens.get(scan) {
                        Some(MacroToken::Open(_)) => group += 1,
                        Some(MacroToken::Close) => {
                            if group == 0 {
                                break;
                            }
                            group -= 1;
                        }
                        Some(MacroToken::Punct('<')) if group == 0 => angle += 1,
                        Some(MacroToken::Punct('-')) if group == 0 && punct_at(scan + 1, '>') => {
                            scan += 1;
                        }
                        Some(MacroToken::Punct('>')) if group == 0 => {
                            angle -= 1;
                            if angle == 0 {
                                found = Some(scan + 1);
                                break;
                            }
                        }
                        Some(MacroToken::Punct(';')) if group == 0 => break,
                        _ => {}
                    }
                    scan += 1;
                }
                found
            } else {
                None
            };
            if matches!(
                call_at.and_then(|call| tokens.get(call)),
                Some(MacroToken::Open('('))
            ) {
                offenders.push((line, ".$..()".to_string()));
            }
        }
        // A grouped simple receiver (`($b).spawn()`,
        // `(&b).spawn()`, `(&mut $b).spawn()`,
        // `(self.cmd).spawn()`, `{ $b }.spawn()`,
        // `({ $b }).spawn()`, `{ unsafe { $b } }.spawn()`):
        // the group before the dot holds only the
        // receiver, so it reads the same as the plain
        // shape.
        if matches!(name, "spawn" | "spawn_scoped")
            && at >= 2
            && punct_at(at - 1, '.')
            && matches!(tokens.get(at - 2), Some(MacroToken::Close))
        {
            let mut depth = 0usize;
            let mut open = None;
            for back in (0..at - 1).rev() {
                match tokens.get(back) {
                    Some(MacroToken::Close) => depth += 1,
                    Some(MacroToken::Open(_)) => {
                        depth -= 1;
                        if depth == 0 {
                            open = Some(back);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            // Only a parenthesised group or a brace block
            // is a grouped receiver, and a call or macro
            // argument list is a chained receiver, left
            // alone like any other chain: the call's
            // return type is not visible in the token
            // stream. An index group is a chain the same
            // way.
            if let Some(open) = open
                && matches!(tokens.get(open), Some(MacroToken::Open('(' | '{')))
                && !group_is_call_arguments(&tokens, open)
            {
                let mut inner = &tokens[open + 1..at - 2];
                let mut inner_at = open + 1;
                // Unwrap nested groups and references, with
                // the `mut` of a mutable borrow (`&mut $b`),
                // an attribute before the receiver or a
                // nested group (`{ #[cfg(unix)] $b }`,
                // `{ #[allow(dead_code)] unsafe { $b } }`),
                // and a block keyword or label before a
                // nested brace group (`{ unsafe { $b } }`,
                // `{ 'a: { $b } }`). A nested brace group
                // unwraps only as a block, not as macro
                // arguments.
                loop {
                    let grouped = inner.len() >= 2
                        && matches!(inner.last(), Some(MacroToken::Close))
                        && match inner.first() {
                            Some(MacroToken::Open('(')) => true,
                            Some(MacroToken::Open('{')) => {
                                !group_is_call_arguments(&tokens, inner_at)
                            }
                            _ => false,
                        };
                    // A block keyword (`unsafe`, `const`,
                    // `async`, `loop`, with the `move` of
                    // `async move`) or a label (`'a:`)
                    // directly before a nested brace group,
                    // or a label before such a keyword, with
                    // an attribute run between the prefix
                    // and the group: the group is the
                    // block, so skip the prefix and keep
                    // unwrapping.
                    let block_prefix = {
                        let is_keyword = |at: usize| {
                            matches!(inner.get(at), Some(MacroToken::Ident(name, _))
                            if matches!(
                                name.as_str(),
                                "unsafe" | "const" | "async" | "loop"
                            ))
                        };
                        let is_brace =
                            |at: usize| matches!(inner.get(at), Some(MacroToken::Open('{')));
                        // The token after any attribute
                        // run starting at `at`.
                        let after_attributes = |at: usize| {
                            let mut at = at;
                            loop {
                                let attribute =
                                    attribute_prefix_len(inner.get(at..).unwrap_or(&[]));
                                if attribute == 0 {
                                    return at;
                                }
                                at += attribute;
                            }
                        };
                        if matches!(inner.first(), Some(MacroToken::Ident(name, _)) if name == "async")
                            && matches!(inner.get(1), Some(MacroToken::Ident(name, _)) if name == "move")
                            && is_brace(after_attributes(2))
                        {
                            2
                        } else if is_keyword(0) && is_brace(after_attributes(1)) {
                            1
                        } else if matches!(
                            inner,
                            [
                                MacroToken::Punct('\''),
                                MacroToken::Ident(..),
                                MacroToken::Punct(':'),
                                ..
                            ]
                        ) && (is_brace(after_attributes(3))
                            || is_keyword(after_attributes(3)))
                        {
                            3
                        } else {
                            0
                        }
                    };
                    let attribute = attribute_prefix_len(inner);
                    if attribute > 0 {
                        inner = &inner[attribute..];
                        inner_at += attribute;
                    } else if grouped {
                        inner = &inner[1..inner.len() - 1];
                        inner_at += 1;
                    } else if block_prefix > 0 && matches!(inner.last(), Some(MacroToken::Close)) {
                        inner = &inner[block_prefix..];
                        inner_at += block_prefix;
                    } else if matches!(inner.first(), Some(MacroToken::Punct('&'))) {
                        inner = &inner[1..];
                        inner_at += 1;
                        // A reference lifetime (`&'a mut $b`)
                        // or raw reference (`&raw const $b`)
                        // before the receiver.
                        let reference_prefix = match inner {
                            [MacroToken::Punct('\''), MacroToken::Ident(..), ..] => 2,
                            [MacroToken::Ident(raw, _), MacroToken::Ident(kind, _), ..]
                                if raw == "raw" && matches!(kind.as_str(), "const" | "mut") =>
                            {
                                2
                            }
                            _ => 0,
                        };
                        inner = &inner[reference_prefix..];
                        inner_at += reference_prefix;
                        if matches!(
                            inner.first(),
                            Some(MacroToken::Ident(name, _)) if name == "mut"
                        ) {
                            inner = &inner[1..];
                            inner_at += 1;
                        }
                    } else if matches!(inner.first(), Some(MacroToken::Punct('*'))) {
                        inner = &inner[1..];
                        inner_at += 1;
                    } else {
                        break;
                    }
                }
                let fragment = matches!(inner.first(), Some(MacroToken::Punct('$')));
                let receiver = if fragment { &inner[1..] } else { inner };
                // A simple receiver: one identifier, or a
                // dotted field path ending in one.
                let simple = !receiver.is_empty()
                    && receiver.iter().enumerate().all(|(offset, token)| {
                        if offset % 2 == 0 {
                            matches!(token, MacroToken::Ident(..))
                        } else {
                            matches!(token, MacroToken::Punct('.'))
                        }
                    })
                    && receiver.len() % 2 == 1;
                if simple && let Some(MacroToken::Ident(receiver_name, _)) = receiver.last() {
                    let bypass = name == "spawn_scoped"
                        || fragment
                        || kinds.thread.contains(receiver_name)
                        || !(kinds.command.contains(receiver_name)
                            || COMMAND_RECEIVER_NAMES.contains(&receiver_name.as_str()));
                    if bypass {
                        offenders.push((line, format!("({receiver_name}).{name}")));
                    }
                }
            }
        }
        if punct_at(at + 1, ':')
            && punct_at(at + 2, ':')
            && let Some((next, _)) = ident_at(at + 3)
        {
            let bypass = match (name, next) {
                ("env", next) if ENV_BANNED_FNS.contains(&next) => !crate_before(at),
                ("thread", "spawn") => !crate_before(at),
                ("Command", "new") => {
                    !(at >= 3
                        && matches!(ident_at(at - 3), Some(("clap", _)))
                        && punct_at(at - 2, ':')
                        && punct_at(at - 1, ':'))
                }
                ("Builder" | "Scope", "spawn" | "spawn_scoped") => true,
                (prev, "spawn_scoped") => prev != "env",
                _ => false,
            };
            if bypass {
                offenders.push((line, path_shape(next)));
            }
        }
        if punct_at(at + 1, '.')
            && let Some((method, _)) = ident_at(at + 2)
        {
            // A fragment receiver (`$cmd.spawn()`) can be
            // filled with a thread builder whatever it is
            // named.
            let fragment = at > 0 && punct_at(at - 1, '$');
            let bypass = match method {
                "spawn_scoped" => true,
                "spawn" => {
                    fragment
                        || kinds.thread.contains(name)
                        || !(kinds.command.contains(name) || COMMAND_RECEIVER_NAMES.contains(&name))
                }
                _ => false,
            };
            if bypass {
                offenders.push((line, format!("{name}.{method}")));
            }
        }
    }
    offenders
}

/// The env seam scan over one parsed file.
struct EnvBypassScan<'a> {
    kinds: &'a ReceiverKinds,
    offenders: Vec<(usize, String)>,
}

impl EnvBypassScan<'_> {
    fn flag_path(&mut self, path: &syn::Path) {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        if let Some(shape) = path_bypass(&segments) {
            let line = path
                .segments
                .first()
                .map_or(0, |segment| segment.ident.span().start().line);
            self.offenders.push((line, shape));
        }
    }

    fn flag_tokens(&mut self, stream: &proc_macro2::TokenStream) {
        self.offenders.extend(macro_bypasses(stream, self.kinds));
    }

    /// A type alias to a seam-named type: `type B =
    /// std::thread::Builder;`, an associated type, or a chain
    /// through a re-export module (`type C = self::foo::Command;`)
    /// names no seam path at the use site, so the alias itself
    /// counts. `clap::Command` and `tempfile::Builder` are not
    /// seam types.
    fn flag_seam_alias(&mut self, ident: &syn::Ident, ty: &syn::Type) {
        let syn::Type::Path(path) = ty else {
            return;
        };
        let segments: Vec<String> = path
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        let (last, prev) = match segments.split_last() {
            Some((last, rest)) => (last.as_str(), rest.last().map(String::as_str)),
            None => return,
        };
        let seam_alias = matches!(last, "Builder" | "Command" | "Scope")
            && !matches!(prev, Some("clap" | "tempfile"));
        if seam_alias {
            self.offenders.push((
                ident.span().start().line,
                format!("type {ident} = {}", segments.join("::")),
            ));
        }
    }
}

impl syn::visit::Visit<'_> for EnvBypassScan<'_> {
    fn visit_path(&mut self, node: &syn::Path) {
        self.flag_path(node);
        syn::visit::visit_path(self, node);
    }

    fn visit_expr_path(&mut self, node: &syn::ExprPath) {
        // A qualified UFCS call: `<Builder>::spawn(..)`,
        // `<Command>::new(..)`. The path alone names only the
        // function, so the qualified type decides.
        if let Some(qself) = &node.qself
            && let Some(kind) = type_kind(&qself.ty)
            && let Some(last) = node.path.segments.last()
        {
            let function = last.ident.to_string();
            let bypass = matches!(
                (kind, function.as_str()),
                (ReceiverKind::Thread, "spawn" | "spawn_scoped") | (ReceiverKind::Command, "new")
            );
            if bypass {
                self.offenders
                    .push((last.ident.span().start().line, format!("<...>::{function}")));
            }
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_item_use(&mut self, node: &syn::ItemUse) {
        let mut prefix = Vec::new();
        if node.leading_colon.is_some() {
            prefix.push(String::new());
        }
        let mut leaves = Vec::new();
        expand_use_tree(&node.tree, &mut prefix, &mut leaves);
        for (segments, rename, glob, line) in leaves {
            let segments: Vec<String> = segments
                .into_iter()
                .filter(|segment| !segment.is_empty())
                .collect();
            if let Some(shape) = use_leaf_bypass(&segments, rename.as_deref(), glob) {
                self.offenders.push((line, shape));
            }
        }
    }

    fn visit_item_type(&mut self, node: &syn::ItemType) {
        self.flag_seam_alias(&node.ident, &node.ty);
        syn::visit::visit_item_type(self, node);
    }

    fn visit_impl_item_type(&mut self, node: &syn::ImplItemType) {
        self.flag_seam_alias(&node.ident, &node.ty);
        syn::visit::visit_impl_item_type(self, node);
    }

    fn visit_trait_item_type(&mut self, node: &syn::TraitItemType) {
        if let Some((_, ty)) = &node.default {
            self.flag_seam_alias(&node.ident, ty);
        }
        syn::visit::visit_trait_item_type(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &syn::ExprMethodCall) {
        let method = node.method.to_string();
        let bypass = match method.as_str() {
            "spawn_scoped" => true,
            "spawn" => {
                !receiver_is_command(&node.receiver, self.kinds)
                    && !receiver_roots_at_command_new(&node.receiver)
            }
            _ => false,
        };
        if bypass {
            self.offenders
                .push((node.method.span().start().line, format!(".{method}(")));
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &syn::Macro) {
        // Every macro position (expression, item, statement,
        // type, pattern) visits its `Macro` node here. An
        // `include!` pulls in a file outside the scanned tree.
        if let Some(last) = node.path.segments.last()
            && last.ident == "include"
        {
            self.offenders
                .push((last.ident.span().start().line, "include!".to_string()));
        }
        self.flag_tokens(&node.tokens);
        syn::visit::visit_macro(self, node);
    }

    fn visit_attribute(&mut self, node: &syn::Attribute) {
        let path = node.path();
        let last = path
            .segments
            .last()
            .map(|segment| segment.ident.to_string());
        let line = path
            .segments
            .first()
            .map_or(0, |segment| segment.ident.span().start().line);
        // `#[path = "..."]` redirects a module outside the
        // scanned tree.
        if last.as_deref() == Some("path") {
            self.offenders.push((line, "#[path]".to_string()));
        }
        if let syn::Meta::List(list) = &node.meta {
            let mut tokens = Vec::new();
            flatten_macro_tokens(&list.tokens, &mut tokens);
            for (at, token) in tokens.iter().enumerate() {
                let MacroToken::Ident(name, _) = token else {
                    continue;
                };
                // `cfg_attr(..., path = "...")` is the same
                // redirection behind a cfg.
                if name == "path" && matches!(tokens.get(at + 1), Some(MacroToken::Punct('='))) {
                    self.offenders.push((line, "cfg_attr(path)".to_string()));
                }
            }
            // Silencing the clippy seam lint in library code:
            // a direct allow/expect of a covering lint, or
            // one nested behind a cfg_attr. Inner attributes
            // visit here the same way.
            if let Some(level @ ("allow" | "expect")) = last.as_deref() {
                for token in &tokens {
                    if let MacroToken::Ident(name, _) = token
                        && silencing_lint(name)
                    {
                        self.offenders.push((line, format!("{level}({name})")));
                    }
                }
            } else {
                self.offenders.extend(silencing_allows(&tokens));
            }
            self.flag_tokens(&list.tokens);
        }
        syn::visit::visit_attribute(self, node);
    }
}

/// The seam methods `clippy.toml` must disallow.
fn seam_disallowed_paths() -> Vec<String> {
    let mut required: Vec<String> = ENV_BANNED_FNS
        .iter()
        .map(|name| format!("std::env::{name}"))
        .collect();
    required.extend(
        [
            "std::thread::spawn",
            "std::thread::Builder::spawn",
            "std::thread::Builder::spawn_scoped",
            "std::thread::Scope::spawn",
            "std::process::Command::new",
        ]
        .iter()
        .map(|path| path.to_string()),
    );
    required
}

/// The ways the seam enforcement config is weakened, parsed
/// as TOML so a commented-out entry does not count:
/// `clippy.toml` must disallow every seam method, and no
/// Cargo lint table or cargo config rustflags may allow
/// the lint (or a group covering it) back. Both cargo
/// config spellings count — `.cargo/config.toml` and the
/// extensionless `.cargo/config`, which cargo reads the
/// same way. In either, an `[env] CLIPPY_CONF_DIR`
/// redirects clippy at another config, a `[build]`
/// `rustc`, `rustc-wrapper`, or `rustc-workspace-wrapper`
/// redirects the compiler invocation, and an `[alias]`
/// `clippy` shadows the external clippy subcommand, so
/// each counts too, in table, dotted, and inline form.
fn seam_config_offenders(
    clippy_toml: &str,
    cargo_toml: &str,
    cargo_configs: &[(&str, Option<&str>)],
) -> Vec<String> {
    let mut offenders = Vec::new();
    match clippy_toml.parse::<toml::Table>() {
        Ok(table) => {
            let disallowed: Vec<&str> = table
                .get("disallowed-methods")
                .and_then(toml::Value::as_array)
                .map(|entries| {
                    entries
                        .iter()
                        .filter_map(|entry| {
                            entry
                                .as_str()
                                .or_else(|| entry.get("path").and_then(toml::Value::as_str))
                        })
                        .collect()
                })
                .unwrap_or_default();
            for path in seam_disallowed_paths() {
                if !disallowed.contains(&path.as_str()) {
                    offenders.push(format!("clippy.toml does not disallow {path}"));
                }
            }
        }
        Err(err) => offenders.push(format!("clippy.toml does not parse: {err}")),
    }
    match cargo_toml.parse::<toml::Table>() {
        Ok(table) => {
            for (where_, lints) in [
                ("lints", table.get("lints")),
                (
                    "workspace.lints",
                    table.get("workspace").and_then(|ws| ws.get("lints")),
                ),
            ] {
                let Some(lints) = lints.and_then(toml::Value::as_table) else {
                    continue;
                };
                for (tool, table) in lints {
                    let Some(table) = table.as_table() else {
                        continue;
                    };
                    for (lint, value) in table {
                        let level = value
                            .as_str()
                            .or_else(|| value.get("level").and_then(toml::Value::as_str));
                        if silencing_lint(&lint.replace('-', "_")) && level == Some("allow") {
                            offenders.push(format!("Cargo.toml [{where_}.{tool}] allows {lint}"));
                        }
                    }
                }
            }
        }
        Err(err) => offenders.push(format!("Cargo.toml does not parse: {err}")),
    }
    for (name, config) in cargo_configs {
        let Some(config) = config else {
            continue;
        };
        match config.parse::<toml::Table>() {
            Ok(table) => {
                if table
                    .get("env")
                    .and_then(toml::Value::as_table)
                    .is_some_and(|env| env.contains_key("CLIPPY_CONF_DIR"))
                {
                    offenders.push(format!("{name} [env] sets CLIPPY_CONF_DIR"));
                }
                if let Some(build) = table.get("build").and_then(toml::Value::as_table) {
                    for key in ["rustc", "rustc-wrapper", "rustc-workspace-wrapper"] {
                        if build.contains_key(key) {
                            offenders.push(format!("{name} [build] sets {key}"));
                        }
                    }
                }
                if table
                    .get("alias")
                    .and_then(toml::Value::as_table)
                    .is_some_and(|alias| alias.contains_key("clippy"))
                {
                    offenders.push(format!("{name} [alias] shadows clippy"));
                }
                let mut rustflags: Vec<String> = Vec::new();
                let mut collect = |value: Option<&toml::Value>| {
                    if let Some(flags) = value.and_then(toml::Value::as_array) {
                        rustflags.extend(
                            flags
                                .iter()
                                .filter_map(toml::Value::as_str)
                                .map(str::to_string),
                        );
                    }
                };
                collect(table.get("build").and_then(|build| build.get("rustflags")));
                if let Some(targets) = table.get("target").and_then(toml::Value::as_table) {
                    for target in targets.values() {
                        collect(target.get("rustflags"));
                    }
                }
                for (at, flag) in rustflags.iter().enumerate() {
                    let next = rustflags
                        .get(at + 1)
                        .map(String::as_str)
                        .unwrap_or_default();
                    let silences = (flag == "--cap-lints" && next == "allow")
                        || flag == "--cap-lints=allow"
                        || ((flag == "-A" || flag == "--allow")
                            && silencing_lint(next.rsplit("::").next().unwrap_or_default()))
                        || flag
                            .strip_prefix("-A")
                            .or_else(|| flag.strip_prefix("--allow="))
                            .is_some_and(|lint| {
                                silencing_lint(lint.rsplit("::").next().unwrap_or_default())
                            });
                    if silences {
                        offenders.push(format!("{name} rustflags silence the seam lint: {flag}"));
                    }
                }
            }
            Err(err) => {
                offenders.push(format!("{name} does not parse: {err}"));
            }
        }
    }
    offenders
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
    /// through `crate::env`, so a test pin reaches every read.
    /// This scan catches the plain bypass shapes in library
    /// files outside `src/env.rs` under `cargo test`; clippy's
    /// `disallowed_methods` is the enforcement over compiled
    /// code (see `env_bypass_offenders`). The binary entry
    /// points (`src/main.rs` and `src/bin/`) read argv and
    /// their startup variables directly and are outside the
    /// pin.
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
            let found = env_bypass_offenders(&text)
                .unwrap_or_else(|err| panic!("{} parses: {err}", file.display()));
            for (line, shape) in found {
                offenders.push(format!("{}:{line}: {shape}", file.display()));
            }
        }
        assert!(
            offenders.is_empty(),
            "library lines bypass crate::env:\n{}",
            offenders.join("\n")
        );
    }

    /// The compiler-resolved seam enforcement is clippy's
    /// `disallowed_methods` in `clippy.toml`: it resolves
    /// aliases, associated types, re-exports, macro fragments
    /// and included files to the same definition, which the
    /// syntax scan above cannot. The config is parsed as
    /// TOML: every seam method must be disallowed, no Cargo
    /// lint table or cargo config (`.cargo/config.toml` or
    /// the extensionless `.cargo/config`) rustflags,
    /// `[env] CLIPPY_CONF_DIR`, `[build]` compiler
    /// redirect, or `[alias] clippy` may allow the lint
    /// back or redirect clippy, and no `.clippy.toml` may
    /// shadow it.
    #[test]
    fn clippy_disallowed_methods_cover_the_env_seam() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(
            !root.join(".clippy.toml").exists(),
            ".clippy.toml shadows clippy.toml"
        );
        let clippy = fs::read_to_string(root.join("clippy.toml")).expect("clippy.toml reads");
        let cargo = fs::read_to_string(root.join("Cargo.toml")).expect("Cargo.toml reads");
        let cargo_config = fs::read_to_string(root.join(".cargo/config.toml")).ok();
        let cargo_config_ext = fs::read_to_string(root.join(".cargo/config")).ok();
        let offenders = seam_config_offenders(
            &clippy,
            &cargo,
            &[
                (".cargo/config.toml", cargo_config.as_deref()),
                (".cargo/config", cargo_config_ext.as_deref()),
            ],
        );
        assert!(
            offenders.is_empty(),
            "seam enforcement config weakened:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn seam_config_scan_catches_silencing_config() {
        let entries: Vec<String> = seam_disallowed_paths()
            .iter()
            .map(|path| format!("{{ path = \"{path}\" }}"))
            .collect();
        let clippy = format!("disallowed-methods = [{}]\n", entries.join(", "));
        let cargo = "[lints.clippy]\nall = { level = \"warn\", priority = -1 }\n\
                     pedantic = { level = \"allow\", priority = -1 }\n";
        assert!(seam_config_offenders(&clippy, cargo, &[]).is_empty());
        // A commented-out entry is not an entry.
        let commented = clippy.replacen(
            "{ path = \"std::env::var\" }",
            "# { path = \"std::env::var\" }",
            1,
        );
        assert!(!seam_config_offenders(&commented, cargo, &[]).is_empty());
        assert!(!seam_config_offenders("", cargo, &[]).is_empty());
        // Cargo lint tables allowing the lint back, in string
        // and table form, at package and workspace level.
        for weakened in [
            "[lints.clippy]\ndisallowed_methods = \"allow\"\n",
            "[lints.clippy]\ndisallowed_methods = { level = \"allow\" }\n",
            "[lints.clippy]\nall = \"allow\"\n",
            "[lints.rust]\nwarnings = \"allow\"\n",
            "[workspace.lints.clippy]\ndisallowed_methods = \"allow\"\n",
        ] {
            assert!(
                !seam_config_offenders(&clippy, weakened, &[]).is_empty(),
                "missed: {weakened}"
            );
        }
        // Rustflags silencing the lint, an [env]
        // CLIPPY_CONF_DIR redirecting clippy at another
        // config, a [build] compiler redirect, and an
        // [alias] clippy shadowing the external subcommand,
        // in string, table, dotted, and inline form.
        for config in [
            "[build]\nrustflags = [\"--cap-lints\", \"allow\"]\n",
            "[build]\nrustflags = [\"-A\", \"warnings\"]\n",
            "[build]\nrustflags = [\"-Aclippy::all\"]\n",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"--allow=clippy::disallowed_methods\"]\n",
            "[env]\nCLIPPY_CONF_DIR = \"empty\"\n",
            "[env]\nCLIPPY_CONF_DIR = { value = \"empty\", force = true }\n",
            "[build]\nrustc = \"./rustcwrap.sh\"\n",
            "[build]\nrustc-wrapper = \"./wrap.sh\"\n",
            "[build]\nrustc-workspace-wrapper = \"./wrap.sh\"\n",
            "build.rustc-wrapper = \"./wrap.sh\"\n",
            "build = { rustc = \"./rustcwrap.sh\" }\n",
            "[alias]\nclippy = \"build\"\n",
            "alias.clippy = \"build\"\n",
        ] {
            for name in [".cargo/config.toml", ".cargo/config"] {
                assert!(
                    !seam_config_offenders(&clippy, cargo, &[(name, Some(config))]).is_empty(),
                    "missed in {name}: {config}"
                );
            }
        }
        let clean_alias = "[build]\njobs = 2\n[alias]\nb = \"build\"\n";
        assert!(
            seam_config_offenders(&clippy, cargo, &[(".cargo/config.toml", Some(clean_alias))])
                .is_empty()
        );
        let clean = "[env]\nRUST_MIN_STACK = \"8388608\"\n";
        assert!(
            seam_config_offenders(
                &clippy,
                cargo,
                &[(".cargo/config.toml", Some(clean)), (".cargo/config", None),]
            )
            .is_empty()
        );
    }

    #[test]
    fn env_bypass_scan_catches_aliased_and_chained_shapes() {
        for source in [
            "fn f() { let v = std::env::var(\"X\"); }",
            "use std::env; fn f() { let v = env::var(\"X\"); }",
            "use std::env as e;",
            "use crate::env as e;",
            "use std::env::{var, temp_dir};",
            "use std::env::var as read_var;",
            "use std::thread; fn f() { thread::spawn(|| {}); }",
            "use std::thread as t;",
            "use std::thread::{spawn};",
            "use std::env::*;",
            "use std::thread::*;",
            "fn f() { std::thread::Builder::new().spawn(|| {}); }",
            "use std::thread::Builder; fn f() { Builder::new().spawn(|| {}); }",
            "use std::thread::Scope; fn d(s: &Scope) { s.spawn(|| {}); }",
            "fn f(b: std::thread::Builder) { b.spawn(|| {}); }",
            "fn f(builder: std::thread::Builder, scope: &std::thread::Scope) { builder.spawn_scoped(scope, || {}); }",
            "fn f(x: std::thread::Builder, scope: &std::thread::Scope) { x.spawn_scoped(scope, || {}); }",
            "fn f() { let c = clap::Command::new(\"x\"); let p = std::process::Command::new(\"git\"); }",
            "use std::process::Command as Cmd;",
            "use std::process::{Child, Command as Cmd};",
            "fn f(scope: &std::thread::Scope) { scope.spawn(|| {}); }",
            // Grouped and nested renamed imports.
            "use std::{env as e, thread as t}; fn f() { let v = e::var(\"X\"); t::spawn(|| {}); }",
            "use std::env::{self as e2}; fn f() { let v = e2::var(\"X\"); }",
            "use std::thread::{self as t2}; fn f() { t2::spawn(|| {}); }",
            "use std::{env::{var as read_var}}; fn f() { let v = read_var(\"X\"); }",
            "use std::{thread::{spawn as go}}; fn f() { go(|| {}); }",
            "use std::{\n    env as e3,\n};\nfn f() { let v = e3::var(\"X\"); }",
            // Type aliases and function pointers.
            "type B = std::thread::Builder; fn f() { B::new().spawn(|| {}); }",
            "type Cmd = std::process::Command; fn f() { Cmd::new(\"git\"); }",
            "fn f() { let make = std::process::Command::new; let c = make(\"git\"); }",
            "fn f() { let go = std::thread::spawn; go(|| {}); }",
            "use clap::Command as Cmd; fn f() { Cmd::new(\"build\"); }",
            "use std::thread::Builder as B; fn f() { B::new().spawn(|| {}); }",
            "use std::thread::Scope as S; fn f(s: &S) { s.spawn(|| {}); }",
            "fn f() { let x = 1; std::thread::Builder::new()\n.spawn(|| {}); }",
            // UFCS spawns.
            "fn f() { std::thread::Builder::spawn(std::thread::Builder::new(), || {}); }",
            "fn f(s: &std::thread::Scope) { std::thread::Scope::spawn(s, || {}); }",
            "fn f(s: &std::thread::Scope) { std::thread::Builder::spawn_scoped(std::thread::Builder::new(), s, || {}); }",
            "fn f(b: std::thread::Builder) { <std::thread::Builder>::spawn(b, || {}); }",
            // Receivers named for commands, factories, and
            // parenthesized receivers.
            "fn f() { let command_builder = std::thread::Builder::new(); command_builder.spawn(|| {}); }",
            "fn f() { std::thread::scope(|cmd_scope| { cmd_scope.spawn(|| {}); }); }",
            "fn make_builder() -> std::thread::Builder { std::thread::Builder::new() } fn f() { make_builder().spawn(|| {}); }",
            "fn f() { let b = std::thread::Builder::new(); (b).spawn(|| {}); }",
            "fn f() { std::thread::scope(|s| { (&*s).spawn(|| {}); }); }",
            "fn f(s: &mut std::thread::Scope) { (&mut s).spawn(|| {}); }",
            // An exact command name the file shows as a thread
            // builder, bound or typed.
            "fn f() { let cmd = std::thread::Builder::new(); cmd.spawn(|| {}); }",
            "fn f(cmd: std::thread::Builder) { cmd.spawn(|| {}); }",
            // A bypass inside a macro body.
            "fn f() { let s = format!(\"{:?}\", std::env::var(\"X\")); }",
            "fn f(s: &std::thread::Scope) { assert!(s.spawn(|| {}).join().is_ok()); }",
            // `super::`/`self::` do not prove the seam: a parent
            // module can re-export `std::env`/`std::thread`.
            "mod outer { use std::env; use std::thread; mod inner { fn f() { let v = super::env::var(\"X\"); super::thread::spawn(|| {}); } } }",
            "fn f() { let v = self::env::var(\"X\"); }",
            // Associated-type aliases and alias chains through a
            // re-export module name no seam path at the use site.
            "trait Seam { type B; type C; } struct Holder; impl Seam for Holder { type B = std::thread::Builder; type C = std::process::Command; }",
            "trait Seam { type B = std::thread::Builder; }",
            "mod foo { pub use std::process::Command; pub use std::thread::Builder; } type ChainC = self::foo::Command; type ChainB = self::foo::Builder;",
            // Included and path-redirected files sit outside the
            // scanned tree.
            "include!(\"evil.inc\");",
            "#[path = \"../outside.rs\"] mod outside;",
            "#[cfg_attr(test, path = \"../outside.rs\")] mod outside;",
            // Silencing the clippy seam lint in library code:
            // every allow form that covers the lint, outer,
            // inner, behind a cfg, or generated by a macro.
            "#[allow(clippy::disallowed_methods)] fn f() {}",
            "#[cfg_attr(test, allow(clippy::disallowed_methods))] fn f() {}",
            "#[allow(clippy::all)] fn f() {}",
            "#[allow(warnings)] fn f() {}",
            "#[allow(all)] fn f() {}",
            "#![allow(warnings)] fn f() {}",
            "#[cfg_attr(unix, allow(warnings))] fn f() {}",
            "#[cfg_attr(unix, allow(clippy::all))] fn f() {}",
            "#[expect(clippy::disallowed_methods)] fn f() {}",
            "#[allow(clippy::disallowed_types)] fn f() {}",
            "mod m { #![allow(warnings)] }",
            "macro_rules! m { () => { #[allow(warnings)] fn f() {} } }",
            // Macro fragments composing the seam path: the
            // scan is cfg-blind, so a fragment under a cfg no
            // CI leg compiles counts the same.
            "macro_rules! read_env { ($m:ident) => { $m::var(\"X\") } }",
            "#[cfg(target_os = \"freebsd\")] macro_rules! read_env { ($m:ident) => { $m::var(\"X\") } }",
            "#[cfg(target_arch = \"riscv64\")] macro_rules! go { ($t:ident) => { $t::spawn(|| {}) } }",
            "#[cfg(any())] fn f() { let v = std::env::var(\"X\"); }",
            "macro_rules! make { ($c:ident) => { $c::new(\"git\") } }",
            "macro_rules! go { ($cmd:ident) => { $cmd.spawn() } }",
            "#[allow(warnings)] macro_rules! read_env { ($m:ident) => { $m::var(\"X\") } } fn f() { read_env!(env); }",
            // Fragment-composed silencing and seam paths: the
            // allow level, the lint name, and both path
            // segments can be fragments, under any cfg.
            "macro_rules! silenced_two { ($l:ident, $a:ident, $b:ident) => { #[allow($l)] fn f() { let v = $a::$b(\"X\"); } } } fn g() { silenced_two!(warnings, env, var); }",
            "macro_rules! silenced_two { ($a:ident, $p:ident, $b:ident) => { #[$a(warnings)] fn f() { let v = $p::$b(\"X\"); } } } fn g() { silenced_two!(allow, env, var); }",
            "macro_rules! m { ($l:ident) => { #[expect($l)] fn f() {} } }",
            "macro_rules! m { ($l:ident) => { #[allow(clippy::$l)] fn f() {} } }",
            "macro_rules! m { ($a:ident, $l:ident) => { #[$a($l)] fn f() {} } }",
            "#[cfg(target_os = \"freebsd\")] macro_rules! m { ($a:ident, $b:ident) => { fn f() { let v = $a::$b(\"X\"); } } }",
            "#[cfg(target_os = \"freebsd\")] macro_rules! m { ($b:ident) => { fn f() { ($b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { (&$b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { (&mut $b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident, $s:ident) => { fn f() { (&mut $b).spawn_scoped($s, || {}); } } }",
            "macro_rules! m { () => { fn f(b: std::thread::Builder) { (&mut b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { ((*&mut $b)).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident, $s:ident) => { fn f() { ($b).spawn_scoped($s, || {}); } } }",
            "macro_rules! m { () => { fn f(b: std::thread::Builder) { (b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = env::$b(\"X\"); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = thread::$b(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = Command::$b(\"git\"); } } }",
            "macro_rules! m { ($b:ident, $m:ident) => { fn f() { $b.$m(); } } }",
            "macro_rules! m { ($b:ident, $m:ident) => { fn f() { $b.$m::<_, _>(); } } }",
            "macro_rules! m { ($b:ident, $m:ident) => { fn f() { ($b).$m::<_, _>(); } } }",
            "macro_rules! m { ($b:ident, $m:ident) => { fn f() { $b.$m::<Vec<_>>(); } } }",
            "macro_rules! m { ($b:ident, $m:ident) => { fn f() { $b.$m::<dyn Fn() -> _>(); } } }",
            "macro_rules! m { ($b:ident, $m:ident) => { fn f() { $b.$m::<{ 1 > 0 }>(); } } }",
            "macro_rules! m { ($b:ident, $m:ident, $t:ident) => { fn f() { $b.$m::<$t>(); } } }",
            "fn f(b: std::thread::Builder) { b.spawn::<_, _>(|| {}); }",
            "macro_rules! m { ($a:ident) => { #[cfg_attr(unix, $a(warnings))] fn f() {} } }",
            "macro_rules! m { ($b:ident) => { fn f() { (($b)).spawn(|| {}); } } }",
            // A grouped receiver after a keyword, a `!`, or
            // an array opening is still the receiver.
            "macro_rules! m { ($b:ident) => { fn f() { return ($b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = !($b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = [($b).spawn(|| {})]; } } }",
            // A brace-block simple receiver reads the same
            // as the parenthesised one, nested either way.
            "macro_rules! m { ($b:ident) => { fn f() { let v = { $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = ({ $b }).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = (( { $b } )).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { return { $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident, $s:ident) => { fn f() { return { $b }.spawn_scoped($s, || {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { &mut $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { ($b) }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = unsafe { $b }.spawn(|| {}); } } }",
            // A block keyword or label before the nested
            // brace group composes the same receiver.
            "macro_rules! m { ($b:ident) => { fn f() { let v = { unsafe { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = (unsafe { $b }).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident, $s:ident) => { fn f() { let v = unsafe { unsafe { $b } }.spawn_scoped($s, || {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = ({ unsafe { $b } }).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = (*unsafe { $b }).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { 'a: { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { const { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = (const { $b }).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { &unsafe { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = unsafe { 'a: { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = ('a: { $b }).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { async { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { async move { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = async move { $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { loop { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { unsafe { const { $b } } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { const { unsafe { $b } } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { unsafe { &mut $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = (&'a $b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = (&'a mut $b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { &'a mut $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = (&raw const $b).spawn(|| {}); } } }",
            // An attribute before the receiver, a nested
            // block keyword or label, or the grouped
            // receiver itself composes the same receiver.
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[allow(dead_code)] $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg_attr(unix, allow(dead_code))] $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { { #![allow(dead_code)] $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[allow(dead_code)] unsafe { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { unsafe { #[cfg(unix)] $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { #[cfg(unix)] { $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { #[allow(dead_code)] ($b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] #[allow(dead_code)] $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = (#[cfg(unix)] $b).spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] ($b) }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] &mut $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] &'a mut $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] *$b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] 'a: { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { 'a: #[cfg(unix)] { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] async move { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] const { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { unsafe #[cfg(unix)] { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { unsafe { #[allow(dead_code)] unsafe { $b } } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { #[cfg(unix)] #[allow(dead_code)] { $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { #[cfg(unix)] unsafe { $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($a:ident, $b:ident) => { fn f() { let v = { #[$a(dead_code)] $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident, $s:ident) => { fn f() { let v = { #[cfg(unix)] $b }.spawn_scoped($s, || {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] self.b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(unix)] loop { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #[cfg(any(unix, windows))] &raw mut $b }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { let v = { #![allow(dead_code)] unsafe { $b } }.spawn(|| {}); } } }",
            "macro_rules! m { ($b:ident) => { fn f() { #[cfg(unix)] 'a: { $b }.spawn(|| {}); } } }",
            "fn f(b: std::thread::Builder) { { b }.spawn(|| {}); }",
            "fn f() { let cmd = { std::thread::Builder::new() }; cmd.spawn(|| {}); }",
        ] {
            let offenders = env_bypass_offenders(source).expect("probe source parses");
            assert!(!offenders.is_empty(), "missed: {source}");
        }
        // Every banned environment function, plain and grouped.
        for name in ENV_BANNED_FNS {
            for source in [
                format!("fn f() {{ let v = std::env::{name}(\"X\"); }}"),
                format!("use std::env::{{{name}}};"),
                format!("use std::{{env::{{{name} as renamed}}}};"),
            ] {
                let offenders = env_bypass_offenders(&source).expect("probe source parses");
                assert!(!offenders.is_empty(), "missed: {source}");
            }
        }
    }

    #[test]
    fn env_bypass_scan_leaves_wrapped_and_unrelated_shapes() {
        for source in [
            "fn f() { let v = crate::env::var(\"X\"); }",
            "fn f() { let d = crate::env::temp_dir(); }",
            "fn f() { crate::env::spawn_thread(|| {}); }",
            "fn f(scope: &std::thread::Scope) { crate::env::spawn_scoped(scope, || {}); }",
            "fn f() { crate::env::spawn_with_builder(std::thread::Builder::new(), || {}); }",
            "fn f() { let c = clap::Command::new(\"build\"); }",
            "type Cmd = clap::Command;",
            "fn f(d: std::time::Duration) { std::thread::sleep(d); }",
            "fn f() { std::thread::scope(|scope| { crate::env::spawn_scoped(scope, || {}); }); }",
            "fn f() { let a = std::env::consts::ARCH; }",
            "fn f() { let d = std::env::current_dir(); }",
            "fn f(path: &std::ffi::OsStr) { for p in std::env::split_paths(path) {} }",
            "use std::env::consts;",
            "use std::process::Command; fn f(cmd: &mut Command) { cmd.spawn(); }",
            "use std::process::{Child, Stdio};",
            "fn f(git_cmd: &mut std::process::Command) { git_cmd.spawn(); }",
            "fn f() { crate::env::command(\"git\").spawn(); }",
            "fn f() { crate::env::command(\"git\").args([\"status\"]).stdin(std::process::Stdio::null()).spawn(); }",
            "fn f() { let mut cmd = crate::env::command(\"git\"); cmd.arg(\"status\"); cmd.spawn(); }",
            "fn f(create: &mut std::process::Command, extract: &mut std::process::Command) { create.stdin(std::process::Stdio::piped()).spawn(); extract.spawn(); }",
            "fn f(cmd: &mut std::process::Command) { (cmd).spawn(); }",
            "struct S { cmd: std::process::Command } impl S { fn f(&mut self) { self.cmd.spawn(); } }",
            "fn f() { tempfile::Builder::new().tempdir(); }",
            "type B = tempfile::Builder;",
            "fn f(base: &str) { UrlBuilder::new(base); }",
            "fn f() { let s = format!(\"{}\", crate::env::temp_dir().display()); }",
            "fn f(cmd: &mut std::process::Command) { assert!(cmd.spawn().is_ok()); }",
            "fn f() { let s = \"std::env::var\"; }",
            // Allows that do not cover the seam lint, and
            // deny/forbid of it, are not silencing.
            "#[allow(dead_code)] fn f() {}",
            "#[allow(clippy::too_many_arguments)] fn f() {}",
            "#[deny(clippy::disallowed_methods)] fn f() {}",
            "#[forbid(clippy::all)] fn f() {}",
            "#[cfg_attr(test, allow(dead_code))] fn f() {}",
            "macro_rules! m { ($m:ident) => { $m::len() } }",
            "macro_rules! m { ($a:ident) => { #[$a(dead_code)] fn f() {} } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { (cmd).spawn(); } } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { (&mut cmd).spawn(); } } }",
            "fn f(cmd: &mut std::process::Command) { (&mut cmd).spawn(); }",
            "macro_rules! m { ($m:ident) => { fn f() { let v = crate::env::$m(\"X\"); } } }",
            "macro_rules! m { ($m:ident) => { fn f() { let v = clap::Command::$m(\"x\"); } } }",
            "macro_rules! m { ($m:ident) => { fn f() { let v = crate::env::$m::<_>(\"X\"); } } }",
            "macro_rules! m { ($m:ident) => { fn f() { let c = clap::Command::$m::<_>(\"x\"); } } }",
            "macro_rules! m { ($b:ident, $m:ident) => { fn f() { let v = $b.$m; } } }",
            // A call argument list is not a grouped receiver:
            // the chain root is the call, whose return type
            // the token stream does not show.
            "macro_rules! m { ($b:ident) => { make_cmd($b).spawn() } }",
            "macro_rules! m { ($b:ident, $s:ident) => { make_cmd($b).spawn_scoped($s, || {}) } }",
            "macro_rules! m { ($b:ident) => { make_cmd(&mut $b).spawn() } }",
            "macro_rules! m { ($b:ident) => { foo::make_cmd($b).spawn() } }",
            "macro_rules! m { ($b:ident) => { make_cmd::<_>($b).spawn() } }",
            "macro_rules! m { ($b:ident) => { make_cmd!($b).spawn() } }",
            "macro_rules! m { ($b:ident) => { (make_cmd)($b).spawn() } }",
            "macro_rules! m { ($b:ident) => { cmds[$b].spawn() } }",
            // A brace group after a macro `!` or a callable
            // name is macro arguments, not a block receiver;
            // a block holding a command receiver is wrapped.
            "macro_rules! m { ($b:ident) => { make_cmd!{$b}.spawn() } }",
            "macro_rules! m { ($b:ident) => { foo::make_cmd!{$b}.spawn() } }",
            "macro_rules! m { ($b:ident, $m:ident) => { $m!{$b}.spawn() } }",
            "macro_rules! m { ($b:ident) => { (make_cmd!{$b}).spawn() } }",
            "macro_rules! m { ($b:ident) => { make_cmd{$b}.spawn() } }",
            "macro_rules! m { ($b:ident) => { cmds[($b)].spawn() } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { { cmd }.spawn(); } } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { { unsafe { cmd } }.spawn(); } } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { (unsafe { cmd }).spawn(); } } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { { 'a: { cmd } }.spawn(); } } }",
            "macro_rules! m { ($b:ident) => { { make_cmd!{$b} }.spawn() } }",
            "macro_rules! m { ($b:ident) => { { unsafe { make_cmd!{$b} } }.spawn() } }",
            "macro_rules! m { ($b:ident) => { { unsafe { make_cmd{$b} } }.spawn() } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { (&'a mut cmd).spawn(); } } }",
            "fn f(cmd: &mut std::process::Command) { { cmd }.spawn(); }",
            "fn f(cmd: &mut std::process::Command) { { unsafe { cmd } }.spawn(); }",
            "fn f(cmd: &mut std::process::Command) { 'a: { cmd }.spawn(); }",
            "fn f(cmd: &mut std::process::Command) { unsafe { cmd }.spawn(); }",
            "fn f() { { crate::env::command(\"git\") }.spawn(); }",
            "fn f() { let x = { crate::env::command(\"git\") }; x.spawn(); }",
            // An attribute-wrapped command receiver and
            // macro arguments stay wrapped; an index
            // group before call arguments is a chain,
            // not an attribute.
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { { #[cfg(unix)] cmd }.spawn(); } } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { { #[cfg(unix)] unsafe { cmd } }.spawn(); } } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { #[cfg(unix)] { cmd }.spawn(); } } }",
            "macro_rules! m { () => { fn f(cmd: &mut std::process::Command) { #[allow(dead_code)] (cmd).spawn(); } } }",
            "macro_rules! m { ($b:ident) => { { #[cfg(unix)] make_cmd!{$b} }.spawn() } }",
            "macro_rules! m { ($b:ident) => { { #[cfg(unix)] make_cmd{$b} }.spawn() } }",
            "macro_rules! m { ($b:ident) => { #[cfg(unix)] make_cmd!{$b}.spawn() } }",
            "macro_rules! m { ($b:ident) => { #[cfg(unix)] make_cmd{$b}.spawn() } }",
            "macro_rules! m { ($b:ident) => { { unsafe { #[cfg(unix)] make_cmd!{$b} } }.spawn() } }",
            "macro_rules! m { ($b:ident) => { cmds[0]($b).spawn() } }",
            "macro_rules! m { ($b:ident) => { #[cfg(unix)] cmds[$b].spawn() } }",
        ] {
            let offenders = env_bypass_offenders(source).expect("probe source parses");
            assert!(offenders.is_empty(), "flagged {source}: {offenders:?}");
        }
    }
}
