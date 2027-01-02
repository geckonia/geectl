//! The generator: the diff-derived skeleton entry (G1–G6) plus the
//! extracted upstream NEWS section (G7, extraction only —
//! distillation stays human). The entry shape is the file's
//! established one: the version line heads the group as
//! `- Update to version X:` and every detail nests under it as a
//! `* ` sub-bullet; a tarball rename between the two versions is
//! recorded by the version line alone, never listed — the rename
//! compares by the one RPM ordering, so RPM-equal versions are the
//! same release and the tarball change is listed instead; a `-m`
//! message carrying a denylisted signal phrasing is refused
//! outright (signal handling is fixed, never documented). A
//! packaging-only change
//! has no version line and no header to nest under, so its lines
//! stay flat first-level bullets.
//!
//! The output is a draft for a human to complete, never a
//! submission: what the diff cannot supply arrives as explicit
//! `TODO` slots (`reason:`, `upstream highlights:`), and the entry
//! is flagged incomplete (entry-needs-detail) when upstream news exists for the new
//! version and the draft has no substantive line beyond the version
//! line. `generate` never files anything; `--write` prepends the
//! draft into the `.changes` file, and refuses an incomplete draft.

use super::version::{VersionKey, is_version_token, normalize_version_token};
use crate::changelog::changes::{
    Header, SEPARATOR_LEN, bullet_marker, canonical_changes_ending,
    normalize_changes_content_checked, parse_changes, separator_line, weekday_abbr,
};
use crate::changelog::news::NewsSection;
use crate::changelog::validate::{
    PackageSnapshot, archive_stem, is_archive_file, is_mechanical_bullet, is_substantive_bullet,
    is_todo_marker, mentions_signal_handling,
};
use crate::debug::{flatten_one_line, strip_terminal_controls};
use crate::error::{ErrorKind, GeectlError};
use crate::text::has_suffix_ci;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

/// The generated draft.
#[derive(Debug, Clone)]
pub struct Generation {
    /// The full entry text: separator, header, blank line, body,
    /// trailing blank line — ready to prepend.
    pub entry: String,
    /// entry-needs-detail applies: upstream news exists and the draft has no
    /// substantive line beyond the version line. `--write` refuses
    /// an incomplete draft.
    pub needs_detail: bool,
    /// A NEWS section was found for the new version.
    pub news_found: bool,
    /// The number of `TODO` slots in the draft.
    pub slots: usize,
}

/// Build the current UTC header for `author` (`Name <email>`).
/// The author is flattened to one line: a newline or terminal
/// control in it must not inject a line into the entry header.
pub fn now_header(author: &str) -> Header {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let dt =
        time::OffsetDateTime::from_unix_timestamp(secs).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let date = dt.date();
    Header {
        weekday: weekday_abbr(dt.weekday()).to_string(),
        month: date.month() as u32,
        day: date.day() as u32,
        day_zero_padded: false,
        hour: dt.hour() as u32,
        minute: dt.minute() as u32,
        second: dt.second() as u32,
        year: date.year(),
        author: flatten_one_line(author),
        timestamp: secs,
    }
}

/// Wrap `text` at 67 columns for a bullet with the given first-line
/// prefix and continuation prefix. A word too long for the width
/// stays on a line of its own.
fn wrap_bullet(text: &str, first_prefix: &str, cont_prefix: &str) -> Vec<String> {
    // Every wrapped bullet is one entry line group: terminal
    // controls and bidi marks in the text (an upstream NEWS line
    // is attacker-controlled) never reach the entry.
    let text = strip_terminal_controls(text);
    if text.split_whitespace().next().is_none() {
        // Nothing survives the strip: no bare marker bullet.
        return Vec::new();
    }
    let width = SEPARATOR_LEN;
    let mut lines = Vec::new();
    let mut current = first_prefix.to_string();
    for word in text.split_whitespace() {
        let candidate = if current == first_prefix {
            format!("{current}{word}")
        } else {
            format!("{current} {word}")
        };
        if candidate.chars().count() > width {
            if current != first_prefix {
                lines.push(current.trim_end().to_string());
                current = format!("{cont_prefix}{word}");
            } else {
                // A single word too long for the width: it stays on
                // a line of its own (the changes-file-format exception).
                lines.push(candidate);
                current = cont_prefix.to_string();
            }
        } else {
            current = candidate;
        }
    }
    if !current.trim().is_empty() || lines.is_empty() {
        lines.push(current.trim_end().to_string());
    }
    lines
}

/// Render one `-m` message into entry lines: one bullet, with
/// embedded newlines as indented continuation lines of that bullet
/// and blank lines as paragraph breaks inside it. A leading bullet
/// marker on any line (a `-`/`*`/`+` marker plus any whitespace,
/// or the bare marker alone)
/// is stripped first — the entry renders with `- ` throughout —
/// following the NEWS-line precedent below, and because changes-file-format
/// forbids `* ` at the top level and `+ ` anywhere.
/// Wrapped at 67 columns like every other bullet. A line left
/// empty by the strip is skipped, never wrapped into a bare
/// marker.
pub fn message_bullets(text: &str) -> Vec<String> {
    message_bullets_prefixed(text, "- ", "  ")
}

/// Render one `-m` message as a sub-bullet under the version
/// header: `  * ` first line, `    ` continuations. The nested
/// form is what `generate` uses when the version changed and the
/// header heads the group; the flat form is for packaging-only
/// entries with no header to nest under.
pub fn message_bullets_nested(text: &str) -> Vec<String> {
    message_bullets_prefixed(text, "  * ", "    ")
}

fn message_bullets_prefixed(text: &str, first_prefix: &str, cont_prefix: &str) -> Vec<String> {
    let text = strip_terminal_controls(text);
    let mut lines = Vec::new();
    let mut first = true;
    for physical in text.lines() {
        let trimmed = physical.trim();
        if trimmed.is_empty() {
            lines.push(String::new());
            continue;
        }
        // A leading bullet marker (marker plus any whitespace —
        // a tab strips like a space — or the bare marker alone,
        // `trim()` above already took the space) is stripped,
        // never double-bulleted.
        let clean = if trimmed == "-" || trimmed == "*" || trimmed == "+" {
            ""
        } else {
            bullet_marker(trimmed).map_or(trimmed, |(_, content)| content)
        };
        if clean.is_empty() {
            continue;
        }
        if first {
            lines.extend(wrap_bullet(clean, first_prefix, cont_prefix));
            first = false;
        } else {
            lines.extend(wrap_bullet(clean, cont_prefix, cont_prefix));
        }
    }
    // Leading/trailing blank lines carry nothing — the CLI trims
    // each `-m`, but `generate` is public API, so the trim lives
    // here and both entry points render the same bullet. Interior
    // blank lines stay: paragraph breaks inside the bullet.
    while lines.first().is_some_and(|line| line.is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    lines
}

/// The version a bullet documents, if it documents one: `- Update to`, `- Version`, or `- <name> <version>:` — gated so prose cannot read as a baseline. Normalised the way the validator's claim reader normalises it, so the same bullet reads as the same version on both sides.
fn update_bullet_version(text: &str) -> Option<String> {
    // A tab after the marker or between the words heads the
    // same bullet a space does, at every joint.
    let (marker, body) = bullet_marker(text)?;
    if marker != '-' {
        return None;
    }
    let words: Vec<&str> = body.split_whitespace().collect();
    if words.len() >= 2
        && (words[0].eq_ignore_ascii_case("update") || words[0].eq_ignore_ascii_case("updated"))
        && words[1].eq_ignore_ascii_case("to")
    {
        let mut words = words[2..].iter().copied();
        let mut version = words.next()?;
        if version.eq_ignore_ascii_case("version") {
            version = words.next()?;
        }
        // Normalised like the validator's claim reader, so the
        // same bullet reads as the same version on both sides
        // (`- Update to 2.0!` names `2.0` here too).
        let version = normalize_version_token(version);
        // A leading word is not a version: `- Update to release 2026` names none.
        if !is_version_token(&version) {
            return None;
        }
        return Some(version);
    }
    // `- Version X` (trailing colon tolerated), nothing after it: `- Version 2.0 branch is EOL` is prose, not a record.
    if body
        .get(.."version".len())
        .is_some_and(|head| head.eq_ignore_ascii_case("version"))
    {
        let rest = body["version".len()..]
            .strip_prefix(':')
            .unwrap_or(&body["version".len()..]);
        let rest = rest.trim_start();
        let token = rest.split_whitespace().next()?;
        let version = normalize_version_token(token);
        if !rest[token.len()..].trim().is_empty() {
            return None;
        }
        if is_version_token(&version) {
            return Some(version);
        }
        return None;
    }
    // `- <name> X:` — the name is one token, or a run whose last word starts uppercase; lowercase runs and bare versions are prose.
    // Prose shaped exactly like a header (`- Release Notes 2.0:`) still reads as a version: the shapes are identical.
    // The single-token case is the same: a lone generic header word (`- Release 2.0:`, `- Changes 2.4:`) is prose, not a record —
    // only those words are excluded, any other single token still reads as a package name.
    let without_colon = body.trim_end().strip_suffix(':')?.trim_end();
    let token = without_colon.split_whitespace().last()?;
    let version = normalize_version_token(token);
    if !is_version_token(&version) {
        return None;
    }
    let name = without_colon.strip_suffix(token)?.trim_end();
    let name_words: Vec<&str> = name.split_whitespace().collect();
    if name_words.len() == 1 {
        // A lone generic header word is prose, not a package name.
        if name_words[0].eq_ignore_ascii_case("release")
            || name_words[0].eq_ignore_ascii_case("changes")
        {
            return None;
        }
        return Some(version.to_string());
    }
    if name_words
        .last()
        .is_some_and(|word| word.chars().next().is_some_and(|c| c.is_uppercase()))
    {
        return Some(version.to_string());
    }
    None
}

/// Whether a documented version covers the spec version: the
/// same release by the one RPM ordering, or the documented
/// base carrying a snapshot suffix in the spec (`2.0`
/// documented, `2.0+git...` in the spec). The base must end
/// at a component boundary, and a further numeric component
/// (`2.0.1`, `2.01`) is a different release, not a suffix.
fn documented_version_covers(documented: &str, spec_version: &str) -> bool {
    if VersionKey::new(documented) == VersionKey::new(spec_version) {
        return true;
    }
    let spec_version = normalize_version_token(spec_version);
    let Some(suffix) = spec_version.strip_prefix(documented) else {
        return false;
    };
    let mut chars = suffix.chars();
    match chars.next() {
        // `+` and `^` introduce snapshot metadata on the base,
        // dated or named.
        Some('+' | '^') => chars.next().is_some_and(|c| c.is_ascii_alphanumeric()),
        // Other separators cover only a named suffix component;
        // a numeric one is the next release component.
        Some('.' | '-' | '_' | '~') => chars.next().is_some_and(|c| c.is_ascii_alphabetic()),
        _ => false,
    }
}

/// Whether the local version is new relative to the baseline: the target spec when given, else the version the local `.changes` already documents.
pub fn version_is_new(local: &PackageSnapshot, target: Option<&PackageSnapshot>) -> bool {
    let local_spec = local.first_spec();
    let Some(new_version) = local_spec.as_ref().and_then(|spec| spec.version.clone()) else {
        return false;
    };
    match target {
        Some(target) => {
            let target_spec = target.first_spec();
            let old_version = target_spec.as_ref().and_then(|spec| spec.version.clone());
            match old_version {
                Some(old) => VersionKey::new(&old) != VersionKey::new(&new_version),
                None => true,
            }
        }
        None => {
            // No target: the baseline is the version the local `.changes` already documents, preferring the file matching the spec —
            // in a multibuild tree the alphabetically-first changes file may belong to another subpackage.
            let mut names = local.changes_names();
            if let Some(preferred) = local.first_spec_changes_name()
                && let Some(pos) = names.iter().position(|name| *name == preferred.as_str())
            {
                let name = names.remove(pos);
                names.insert(0, name);
            }
            for name in names {
                let file = parse_changes(&local.files[name]);
                for entry in &file.entries {
                    for (_, text, _) in entry.bullets() {
                        if let Some(documented) = update_bullet_version(&text) {
                            // Both sides compare by the one RPM
                            // ordering through VersionKey: the
                            // documented version is normalised by
                            // `update_bullet_version` and the spec
                            // version by the key, so `v2.0` and
                            // `2.0` name the same release on both
                            // sides. A documented base also covers
                            // its snapshot-suffixed spec version,
                            // or every hotfix re-emits the header.
                            return !documented_version_covers(&documented, &new_version);
                        }
                    }
                }
            }
            true
        }
    }
}

/// How one `-m` message reads, judged on the message joined
/// the way it renders — one bullet, its physical lines as
/// continuations.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MessageKind {
    /// Substantive detail by the validator's one predicate.
    Detail,
    /// An unfilled TODO slot.
    Slot,
    /// Text that renders but is not detail: a mechanical line,
    /// an update line, a bare URL, a degenerate marker.
    Other,
    /// Nothing renders.
    Blank,
}

/// The kind of each `-m` message. Judging physical lines
/// instead let a wrap (or a written break) landing `TODO:` at
/// a continuation's start read as a slot in prose, and a
/// marker's continuation line read as detail; the validator
/// judges the rendered bullet joined, so this side must too or
/// the two disagree on the same entry. Detail is the
/// validator's substantive predicate, not merely "not a
/// marker": a mechanical or update-line message the validator
/// would not count must not clear needs-detail here either.
/// The one slot joining hides — a `reason: TODO` continuation
/// under a mechanical parent — reads as a slot here too, the
/// same shape the validator flags on its physical line: each
/// continuation is checked against the accumulated parent
/// before it, so detail after the slot does not hide it.
fn message_kinds(messages: &[String]) -> Vec<MessageKind> {
    messages
        .iter()
        .map(|message| {
            let text = strip_terminal_controls(message);
            let mut parts: Vec<&str> = Vec::new();
            for physical in text.lines() {
                let trimmed = physical.trim();
                let clean = if trimmed == "-" || trimmed == "*" || trimmed == "+" {
                    ""
                } else {
                    bullet_marker(trimmed)
                        .map_or(trimmed, |(_, content)| content)
                        .trim()
                };
                if !clean.is_empty() {
                    parts.push(clean);
                }
            }
            if parts.is_empty() {
                return MessageKind::Blank;
            }
            let joined = parts.join(" ");
            if is_todo_marker(&joined)
                || (1..parts.len()).any(|i| {
                    is_todo_marker(parts[i]) && is_mechanical_bullet(&parts[..i].join(" "))
                })
            {
                MessageKind::Slot
            } else if is_substantive_bullet(&joined) {
                MessageKind::Detail
            } else {
                MessageKind::Other
            }
        })
        .collect()
}

/// Whether G4 lists `name` as a source file: `.spec` and
/// `.changes` files are not sources, and neither is `_link` —
/// a branch package carries it where the target does not, and
/// listing it would document OBS linkage as a source change.
/// The other OBS files (`_service`, `_constraints`,
/// `_multibuild`) are genuine package content and stay listed.
fn is_g4_source(name: &str) -> bool {
    name != "_link" && !has_suffix_ci(name, ".spec") && !has_suffix_ci(name, ".changes")
}

/// Generate the skeleton entry for a local snapshot, optionally
/// diffed against the target snapshot. `messages` are the `-m`
/// custom-message bullets, one per occurrence, in order; each is
/// the human detail and replaces the TODO summary slot below.
pub fn generate(
    local: &PackageSnapshot,
    target: Option<&PackageSnapshot>,
    author: &str,
    news: Option<&NewsSection>,
    messages: &[String],
) -> Result<Generation, GeectlError> {
    let mut bullets: Vec<String> = Vec::new();
    let mut slots = 0;

    let local_spec = local.first_spec();
    let target_spec = target.and_then(|target| target.first_spec());
    let new_version = local_spec.as_ref().and_then(|spec| spec.version.clone());
    let version_changed = version_is_new(local, target);
    // Signal handling is fixed, never documented in `.changes`:
    // a `-m` message carrying a denylisted phrasing is refused
    // here, at generation time, instead of landing in the entry
    // for the validator to catch. Upstream NEWS text is
    // extraction only and is not filtered — the human distills it,
    // and the validator is the backstop for whatever survives into
    // the entry.
    for message in messages {
        if let Some(term) = mentions_signal_handling(message) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "message mentions signal handling ({term}) — signal handling is fixed, never documented in .changes; reword the message without it"
                ),
            ));
        }
    }
    // NEWS is only for a new version: when the version is
    // unchanged, the upstream section for it was already distilled
    // when the version landed — a hotfix must not re-present it as
    // highlights, demand a summary, or flag needs-detail for it.
    let news = if version_changed { news } else { None };

    // The entry shape is the file's established one: the version
    // line heads the group (`- Update to version X:`) and every
    // detail nests under it as a `* ` sub-bullet. A packaging-only
    // change has no version line and no header to nest under, so
    // its lines stay flat first-level bullets.
    let (detail_first, reason_prefix): (&str, &str) = if version_changed {
        ("  * ", "    ")
    } else {
        ("- ", "  * ")
    };

    // G1: the version line — the header the details nest under.
    if version_changed && let Some(version) = &new_version {
        bullets.push(format!(
            "- Update to version {}:",
            flatten_one_line(version)
        ));
    }

    if let Some(target) = target {
        // A tarball rename between the two versions is recorded by
        // the version line alone: G4 never lists it. The versions
        // come from the specs; without both, no rename is assumed.
        // The versions compare by the one RPM ordering, as
        // `version_is_new` does: RPM-equal versions (`v2.0` and
        // `2.0`) are the same release, so there is no version line
        // to record a rename and G4 lists the tarball change
        // instead — a raw string comparison still skipped both
        // halves, and the change vanished from the entry entirely.
        let rename_versions = match (&local_spec, &target_spec) {
            (Some(local), Some(target)) => match (&local.version, &target.version) {
                (Some(new), Some(old)) if VersionKey::new(old) != VersionKey::new(new) => {
                    Some((old.as_str(), new.as_str()))
                }
                _ => None,
            },
            _ => None,
        };
        // G2: patch add/remove lines, names and direction only.
        let old_patches: BTreeSet<&str> = target
            .files
            .keys()
            .filter(|name| is_patch_file(name))
            .map(String::as_str)
            .collect();
        let new_patches: BTreeSet<&str> = local
            .files
            .keys()
            .filter(|name| is_patch_file(name))
            .map(String::as_str)
            .collect();
        for patch in new_patches.difference(&old_patches) {
            bullets.push(format!("{detail_first}Add {}", flatten_one_line(patch)));
            bullets.push(format!("{reason_prefix}reason: TODO"));
            slots += 1;
        }
        for patch in old_patches.difference(&new_patches) {
            bullets.push(format!("{detail_first}Drop {}", flatten_one_line(patch)));
            bullets.push(format!("{reason_prefix}reason: TODO"));
            slots += 1;
        }
        // G4: source file add/remove lines.
        let old_sources: BTreeSet<&str> = target
            .files
            .keys()
            .filter(|name| is_g4_source(name))
            .map(String::as_str)
            .collect();
        let new_sources: BTreeSet<&str> = local
            .files
            .keys()
            .filter(|name| is_g4_source(name))
            .map(String::as_str)
            .collect();
        for file in new_sources.difference(&old_sources) {
            if is_patch_file(file) {
                continue; // already covered by G2
            }
            if let Some((old, new)) = rename_versions
                && is_tarball_rename(file, &old_sources, new, old)
            {
                continue; // the version line records the rename
            }
            bullets.push(format!("{detail_first}Add {}", flatten_one_line(file)));
        }
        for file in old_sources.difference(&new_sources) {
            if is_patch_file(file) {
                continue;
            }
            if let Some((old, new)) = rename_versions
                && is_tarball_rename(file, &new_sources, old, new)
            {
                continue; // the version line records the rename
            }
            bullets.push(format!("{detail_first}Drop {}", flatten_one_line(file)));
        }
        // G3: Requires/BuildRequires add/remove lines, names only.
        if let (Some(local_spec), Some(target_spec)) = (&local_spec, &target_spec) {
            for (label, old, new) in [
                ("Requires", &target_spec.requires, &local_spec.requires),
                (
                    "BuildRequires",
                    &target_spec.build_requires,
                    &local_spec.build_requires,
                ),
            ] {
                let old_set: BTreeSet<&str> = old.iter().map(String::as_str).collect();
                let new_set: BTreeSet<&str> = new.iter().map(String::as_str).collect();
                for value in new_set.difference(&old_set) {
                    bullets.push(format!(
                        "{detail_first}Add {label}: {}",
                        flatten_one_line(value)
                    ));
                    bullets.push(format!("{reason_prefix}reason: TODO"));
                    slots += 1;
                }
                for value in old_set.difference(&new_set) {
                    bullets.push(format!(
                        "{detail_first}Drop {label}: {}",
                        flatten_one_line(value)
                    ));
                    bullets.push(format!("{reason_prefix}reason: TODO"));
                    slots += 1;
                }
            }
            // G5: license change lines, plus the license-matches-spec cross-check is
            // validation's job.
            if local_spec.license != target_spec.license {
                let old_license = target_spec.license.as_deref().unwrap_or("(none)");
                let new_license = local_spec.license.as_deref().unwrap_or("(none)");
                bullets.push(format!(
                    "{detail_first}Change License: {} -> {}",
                    flatten_one_line(old_license),
                    flatten_one_line(new_license)
                ));
            }
        }
    }

    // G7: the extracted upstream section, as a TODO slot — the text
    // is extracted mechanically, never distilled here. The slot is
    // not substantive: the human still has to distill it. Mechanical
    // file/dependency/license lines are not substantive either: a
    // version line plus a tarball rename is still a bare entry.
    let news_found = news.is_some();
    let has_substantive_beyond_version = bullets.iter().any(|bullet| is_substantive_bullet(bullet));
    // Messages nest under the version header when there is one,
    // and stay flat when the version is unchanged. A blank message
    // (or a bare bullet marker) renders no bullet and is no detail
    // at all — the CLI guards that, and the library must not clear
    // entry-needs-detail for it either.
    let rendered_messages: Vec<Vec<String>> = messages
        .iter()
        .map(|message| {
            if version_changed {
                message_bullets_nested(message)
            } else {
                message_bullets(message)
            }
        })
        .collect();
    // A message that is not substantive detail — TODO markers
    // alone, a mechanical line, an update line, a bare URL —
    // must not clear needs-detail or replace the highlights
    // slot. Detail and slots share the validator's predicates,
    // judged on each message joined as the bullet it renders.
    let kinds = message_kinds(messages);
    let has_message_detail = kinds.contains(&MessageKind::Detail);
    let message_slots = kinds
        .iter()
        .filter(|kind| **kind == MessageKind::Slot)
        .count();
    if has_message_detail {
        // A TODO marker beside real detail is still an unfilled
        // slot, so `--write` refuses until it is filled.
        slots += message_slots;
        // A custom message is the human detail: it replaces the
        // TODO summary slot (the highlights slot below, or the
        // no-news summarize slot), so the extracted NEWS lines go
        // with it — the message is the distilled summary.
        bullets.extend(rendered_messages.into_iter().flatten());
    } else {
        // Non-slot text the human supplied still renders — it
        // is their words, just not detail — beside the slot
        // that still has to be filled. A slot message itself
        // does not render: the highlights/summarize slot below
        // is the one unfilled slot the entry carries.
        for (kind, rendered) in kinds.iter().zip(rendered_messages) {
            if *kind == MessageKind::Other {
                bullets.extend(rendered);
            }
        }
        if let Some(news) = news {
            bullets.push(format!(
            "{detail_first}Upstream highlights (TODO: distill to the user-facing items; drop CI, test-only and non-Linux noise):"
        ));
            slots += 1;
            let mut taken = 0;
            for line in news.text.lines() {
                if taken >= 15 {
                    break;
                }
                // Strip before judging, like message bullets: a
                // control-only line is empty, never a bare marker
                // consuming the highlights cap.
                let stripped = strip_terminal_controls(line);
                let trimmed = stripped.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let clean = bullet_marker(trimmed)
                    .map_or(trimmed, |(_, content)| content)
                    .trim_start_matches(['-', '*', ' ', '\t'])
                    .trim();
                if clean.is_empty() {
                    continue;
                }
                bullets.extend(wrap_bullet(clean, "  * ", "    "));
                taken += 1;
            }
        } else if version_changed {
            // No NEWS section was found: the human still has to look.
            // This is a slot, not an entry-needs-detail flag — upstream may maintain no
            // changelog at all.
            bullets.push(
                "  * TODO: summarize the upstream changes, or state '* No user-visible changes' if the release truly has none"
                    .to_string(),
            );
            slots += 1;
        } else {
            // No replacement slot renders (version unchanged):
            // a supplied slot message still counts, so `--write`
            // refuses the draft it was part of.
            slots += message_slots;
        }
    }

    // Nothing to generate: the version is unchanged, no target
    // diff produced a line, and no message was supplied. An empty
    // entry would be worse than none — refuse loudly and name the
    // remedy instead of printing a bare header.
    if bullets.iter().all(|bullet| bullet.trim().is_empty()) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "nothing to generate: version {} is unchanged, no target diff and no -m message supplied — pass -m with the change description, or diff against a target",
                flatten_one_line(new_version.as_deref().unwrap_or("(no version)"))
            ),
        ));
    }

    // entry-needs-detail: upstream news exists and the draft has no substantive line
    // beyond the version line. A custom message that is
    // substantive detail by the validator's predicate satisfies
    // the message part, so the flag clears. A blank, mechanical,
    // update-line, URL-only, or TODO message clears nothing.
    let needs_detail =
        news_found && version_changed && !has_substantive_beyond_version && !has_message_detail;

    let header = now_header(author);
    let Some(rendered) = header.render() else {
        // Unreachable in practice: `now_header` builds from the
        // `time` calendar, so the month is always in range. The
        // fallible render still needs a total handler here.
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            "the entry header has an out-of-range month",
        ));
    };
    let mut entry = String::new();
    entry.push_str(&separator_line());
    entry.push('\n');
    entry.push_str(&rendered);
    entry.push('\n');
    entry.push('\n');
    for bullet in &bullets {
        entry.push_str(bullet);
        entry.push('\n');
    }
    entry.push('\n');
    Ok(Generation {
        entry,
        needs_detail,
        news_found,
        slots,
    })
}

fn is_patch_file(name: &str) -> bool {
    name.ends_with(".patch") || name.ends_with(".diff") || name.ends_with(".dif")
}

/// Whether `file` is one half of a tarball rename between the two
/// versions: the counterpart is the same stem with the version
/// swapped (`foo-2.0.tar.zst` against `foo-1.0.tar.zst`) — the
/// compression may change too (`foo-1.0.tar.gz` against
/// `foo-2.0.tar.xz`), since the validator flags the add by stem.
/// The version line is the record of the rename, so G4 never lists
/// it. Only archives rename this way; a patch or data file carrying
/// a version in its name is a real add/drop. `from_version` is the
/// version `file` itself carries, `to_version` the counterpart's.
fn is_tarball_rename(
    file: &str,
    counterparts: &BTreeSet<&str>,
    from_version: &str,
    to_version: &str,
) -> bool {
    if !is_archive_file(file) {
        return false;
    }
    let stem = archive_stem(file);
    let swapped_stem = swap_version_component(stem, from_version, to_version);
    if swapped_stem == stem {
        return false; // the version is not a component of the name
    }
    counterparts
        .iter()
        .any(|counterpart| archive_stem(counterpart) == swapped_stem)
}

/// Swap `from_version` for `to_version` where it sits as the first
/// whole `-`/`_`-separated component of `stem`: `foo2-2` with
/// `2`→`3` reads `foo2-3`, not `foo3-3` — a whole-filename
/// `str::replace` also rewrites the `2` in `foo2`, so the drop half
/// of a rename for a digit-suffixed package never matches its
/// counterpart. Only the first component swaps: a stem carrying the
/// version twice (`foo-2-2`) renames to `foo-3-2`, not `foo-3-3`.
/// `.` is a boundary too, but only for a dotted version: `2.0` is
/// the prefix of the longer dotted release `2.0.1`
/// (`foo-2.0.1` with `2.0`→`3.0` reads `foo-3.0.1`), while a bare
/// `2` is not the version of a `2.0` component (`foo-2.0` with
/// `2`→`3` swaps nothing). A version that is not a component of
/// the name swaps nothing.
fn swap_version_component(stem: &str, from_version: &str, to_version: &str) -> String {
    if from_version.is_empty() {
        return stem.to_string();
    }
    let dot_ok = from_version.contains('.');
    let mut start = 0;
    while let Some(pos) = stem[start..].find(from_version) {
        let at = start + pos;
        let before_ok = at == 0
            || matches!(stem.as_bytes()[at - 1], b'-' | b'_')
            || (dot_ok && stem.as_bytes()[at - 1] == b'.');
        let after = at + from_version.len();
        let after_ok = after == stem.len()
            || matches!(stem.as_bytes()[after], b'-' | b'_')
            || (dot_ok && stem.as_bytes()[after] == b'.');
        if before_ok && after_ok {
            return format!("{}{}{}", &stem[..at], to_version, &stem[after..]);
        }
        start = after;
    }
    stem.to_string()
}

/// The result of prepending an entry: the new file content, the
/// encoding the old content was decoded from, when one was guessed
/// or detected (`None` for valid UTF-8), and whether that guess was
/// a single-byte encoding (unverifiable — the write path warns
/// about it instead of refusing).
pub struct PrependedEntry {
    pub content: String,
    pub source_encoding: Option<&'static str>,
    pub guessed_single_byte: bool,
}

/// Prepend an entry to a `.changes` file's content, verifying the
/// insertion: the old content survives as its normalized form and
/// the separator count rises by exactly one. Normalization is the
/// sanctioned rewrite (changes-file-format): trailing whitespace stripped, CRLF→LF,
/// legacy encodings transcoded to UTF-8 — so the suffix check runs
/// on the normalized text, not the raw bytes, and bytes no known
/// encoding decodes refuse the write instead of being kept as
/// U+FFFD. The old file's ending is preserved: a single blank
/// line closing its last entry stays (it is optional at EOF, and
/// dropping it put an unrelated deletion hunk into the tmux 3.8a
/// submission), excess blank lines collapse to that one, and a
/// missing final newline is added.
pub fn prepend_entry(old_bytes: &[u8], entry: &str) -> Result<PrependedEntry, String> {
    let report = normalize_changes_content_checked(old_bytes);
    if report.had_undecodable_bytes {
        return Err(
            "refusing to write: the existing .changes file has bytes no known encoding decodes — fix the encoding by hand first"
                .to_string(),
        );
    }
    // Preserve the old file's ending in its canonical form:
    // one optional blank line closing the last entry stays,
    // excess blank lines collapse to it, a missing final
    // newline is added. A blank-only old file reads as empty.
    // The history-preservation check compares against the same
    // canonical form, so a prepend never rewrites history.
    let old_content = canonical_changes_ending(&report.text);
    let source_encoding = report.source_encoding;
    let guessed_single_byte = report.guessed_single_byte;
    // A fresh file keeps the entry's closing blank line: it is
    // the entry's trailing blank, optional at EOF and accepted by
    // the changes-file-format end-of-file check.
    let new_content = format!("{entry}{old_content}");
    let old_seps = old_content
        .lines()
        .filter(|line| {
            let trimmed = line.trim_end();
            trimmed.len() >= 3 && trimmed.chars().all(|c| c == '-')
        })
        .count();
    let new_seps = new_content
        .lines()
        .filter(|line| {
            let trimmed = line.trim_end();
            trimmed.len() >= 3 && trimmed.chars().all(|c| c == '-')
        })
        .count();
    if !new_content.ends_with(&old_content) || new_seps != old_seps + 1 {
        return Err(
            "prepend verification failed: the old entries did not survive as a normalized suffix"
                .to_string(),
        );
    }
    Ok(PrependedEntry {
        content: new_content,
        source_encoding,
        guessed_single_byte,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changelog::changes::parse_changes;
    use crate::changelog::news::NewsSection;
    use crate::changelog::validate::{ValidateOptions, validate};

    fn snapshot(files: &[(&str, &str)]) -> PackageSnapshot {
        PackageSnapshot {
            files: files
                .iter()
                .map(|(name, content)| ((*name).to_string(), (*content).to_string()))
                .collect(),
            ambiguous_names: Vec::new(),
        }
    }

    const SPEC_V2: &str = "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        foo-2.0.tar.gz\nPatch0:         new.patch\nBuildRequires:  pkgconfig\n%changelog\n";
    const SPEC_V1: &str = "Name:           foo\nVersion:        1.0\nLicense:        MIT\nSource0:        foo-1.0.tar.gz\nPatch0:         old.patch\n%changelog\n";

    /// The written file ends with the given last line plus exactly one newline.
    fn assert_single_trailing_newline(content: &str, last_line: &str) {
        assert!(content.ends_with(&format!("{last_line}\n")));
        assert!(!content.ends_with("\n\n"));
    }

    /// The written file ends with the given last line, its closing
    /// blank line, and nothing after it.
    fn assert_trailing_blank_line(content: &str, last_line: &str) {
        assert!(content.ends_with(&format!("{last_line}\n\n")));
        assert!(!content.ends_with("\n\n\n"));
    }

    /// The file just written passes validate's end-of-file check.
    fn assert_passes_changes_file_format_end_of_file(content: &str) {
        use crate::changelog::validate::Rule;
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", content)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("trailing blank line")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn generate_skeleton_from_the_diff() {
        let target = snapshot(&[
            ("foo.spec", SPEC_V1),
            ("foo-1.0.tar.gz", "binary"),
            ("old.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC_V2),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
        ]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &[],
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 2.0:"));
        assert!(generated.entry.contains("  * Add new.patch"));
        assert!(generated.entry.contains("  * Drop old.patch"));
        assert!(generated.entry.contains("  * Add BuildRequires: pkgconfig"));
        assert!(
            generated
                .entry
                .contains("  * Change License: MIT -> GPL-3.0-only")
        );
        assert!(
            generated
                .entry
                .contains("Upstream highlights (TODO: distill")
        );
        assert!(generated.entry.contains("Fix a crash"));
        assert!(!generated.entry.contains("tar.gz"));
        assert!(generated.news_found);
        // Mechanical lines only (patch, dependency, license, source
        // add/drop): none of them is substantive, so the draft still
        // needs detail even though it is not version-line-only.
        assert!(generated.needs_detail);
        assert!(generated.slots >= 3);
        // The entry ends with a blank line, and the header is canonical.
        assert!(generated.entry.ends_with("\n\n"));
        assert!(generated.entry.starts_with(&"-".repeat(67)));
    }

    #[test]
    fn generate_ignores_uppercase_spec_and_changes_as_sources() {
        // G4 lists added/removed source files, but `.spec` and
        // `.changes` files are not sources — matched
        // case-insensitively, like the validators: renaming
        // `foo.spec` to `FOO.SPEC` must not surface as an added
        // source file, and a dropped `FOO.CHANGES` must not
        // surface as a removed one.
        let target = snapshot(&[("foo.spec", SPEC_V1), ("foo-1.0.tar.gz", "binary")]);
        let local = snapshot(&[("FOO.SPEC", SPEC_V2), ("foo-2.0.tar.gz", "binary")]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(
            !generated.entry.contains("FOO.SPEC"),
            "entry: {}",
            generated.entry
        );
        let target = snapshot(&[
            ("FOO.SPEC", SPEC_V1),
            ("FOO.CHANGES", "old changes"),
            ("foo-1.0.tar.gz", "binary"),
        ]);
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo-2.0.tar.gz", "binary")]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(
            !generated.entry.contains("FOO.SPEC"),
            "entry: {}",
            generated.entry
        );
        assert!(
            !generated.entry.contains("FOO.CHANGES"),
            "entry: {}",
            generated.entry
        );
    }

    #[test]
    fn generate_ignores_the_link_file_as_a_source_in_both_directions() {
        // A branch package carries `_link` where the target does
        // not (and the reverse when the link is dropped): the
        // link is OBS linkage, not a source file, so G4 never
        // lists it. The other OBS files are genuine package
        // content and stay listed in both directions.
        let obs_files = [
            ("_link", "<link/>"),
            ("_service", "<services/>"),
            ("_constraints", "<constraints/>"),
            ("_multibuild", "<multibuild/>"),
        ];
        let mut local_files = vec![("foo.spec", SPEC_V2), ("foo-2.0.tar.gz", "binary")];
        local_files.extend(obs_files);
        let target = snapshot(&[("foo.spec", SPEC_V1), ("foo-1.0.tar.gz", "binary")]);
        let local = snapshot(&local_files);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(
            !generated.entry.contains("_link"),
            "entry: {}",
            generated.entry
        );
        for name in ["_service", "_constraints", "_multibuild"] {
            assert!(
                generated.entry.contains(&format!("  * Add {name}")),
                "entry: {}",
                generated.entry
            );
        }
        let mut target_files = vec![("foo.spec", SPEC_V1), ("foo-1.0.tar.gz", "binary")];
        target_files.extend(obs_files);
        let target = snapshot(&target_files);
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo-2.0.tar.gz", "binary")]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(
            !generated.entry.contains("_link"),
            "entry: {}",
            generated.entry
        );
        for name in ["_service", "_constraints", "_multibuild"] {
            assert!(
                generated.entry.contains(&format!("  * Drop {name}")),
                "entry: {}",
                generated.entry
            );
        }
    }

    #[test]
    fn generate_without_a_target_emits_the_version_line_and_a_slot() {
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let generated = generate(&local, None, "Jane Packager <jane@example.com>", None, &[])
            .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 2.0:"));
        assert!(
            generated
                .entry
                .contains("TODO: summarize the upstream changes")
        );
        assert!(!generated.news_found);
        assert!(!generated.needs_detail);
    }

    #[test]
    fn generate_flags_needs_detail_when_news_exists_and_nothing_else() {
        // A version-only diff (no patch/dep/license/source change)
        // with upstream news: the draft is version-line-only plus
        // the highlights slot, which is not substantive.
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("Version:        1.0", "Version:        2.0");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &[],
        )
        .expect("generation runs");
        assert!(generated.needs_detail);
    }

    #[test]
    fn generate_license_only_change_has_no_slots() {
        // Same version, only the license moved, no news: the draft
        // is one mechanical line with nothing to fill in — the
        // `--write` success case.
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("License:        MIT", "License:        GPL-3.0-only");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(
            generated
                .entry
                .contains("- Change License: MIT -> GPL-3.0-only")
        );
        assert_eq!(generated.slots, 0);
        assert!(!generated.needs_detail);
    }

    #[test]
    fn prepend_entry_verifies_the_insertion() {
        let sep = "-".repeat(67);
        let old =
            format!("{sep}\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Old\n\n");
        let entry =
            format!("{sep}\nThu May 28 10:00:00 UTC 2026 - Jane <jane@example.com>\n\n- New\n\n");
        let new = prepend_entry(old.as_bytes(), &entry).expect("prepend succeeds");
        assert!(new.content.starts_with(&entry));
        assert_trailing_blank_line(&new.content, "- Old");
        assert_eq!(new.source_encoding, None);
    }

    #[test]
    fn prepend_entry_preserves_the_old_files_trailing_blank_line() {
        let sep = "-".repeat(67);
        let old =
            format!("{sep}\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Old\n\n");
        let entry =
            format!("{sep}\nThu May 28 10:00:00 UTC 2026 - Jane <jane@example.com>\n\n- New\n\n");
        let new = prepend_entry(old.as_bytes(), &entry).expect("prepend succeeds");
        assert!(new.content.starts_with(&entry));
        // The inherited closing blank line survives: dropping it
        // is the unrelated bottom-hunk change in a tmux 3.8a entry.
        assert_trailing_blank_line(&new.content, "- Old");
        assert_passes_changes_file_format_end_of_file(&new.content);
    }

    #[test]
    fn prepend_entry_preserves_a_unicode_whitespace_last_line() {
        // An NBSP-only last line is content normalize preserves;
        // prepend keeps it and the written file passes the
        // end-of-file check, which counts blank lines ASCII-only.
        let sep = "-".repeat(67);
        let old = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Old\n\n\u{a0}\n"
        );
        let entry =
            format!("{sep}\nThu May 28 10:00:00 UTC 2026 - Jane <jane@example.com>\n\n- New\n\n");
        let new = prepend_entry(old.as_bytes(), &entry).expect("prepend succeeds");
        assert!(new.content.ends_with("- Old\n\n\u{a0}\n"));
        assert_passes_changes_file_format_end_of_file(&new.content);
    }

    #[test]
    fn prepend_entry_onto_a_unicode_whitespace_only_file_validates_clean() {
        // A fresh prepend onto an NBSP-only old file preserves
        // that line as content; the written file passes validate
        // whole, not only the end-of-file check.
        let sep = "-".repeat(67);
        let entry =
            format!("{sep}\nThu May 28 10:00:00 UTC 2026 - Jane <jane@example.com>\n\n- New\n\n");
        let new = prepend_entry("\u{a0}\n".as_bytes(), &entry).expect("prepend succeeds");
        assert!(new.content.ends_with("\n\n\u{a0}\n"));
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &new.content)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| { f.rule == crate::changelog::validate::Rule::ChangesFileFormat }),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn prepend_entry_onto_a_unicode_whitespace_separator_validates_clean() {
        // The old entry's separator carries a trailing NBSP,
        // which normalize preserves; the written file validates
        // clean with the format lint reaching that entry, and
        // the older entry still matches the target byte for byte.
        let sep = "-".repeat(67);
        let old = format!(
            "{sep}\u{a0}\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Old\n\n"
        );
        let entry =
            format!("{sep}\nThu May 28 10:00:00 UTC 2026 - Jane <jane@example.com>\n\n- New\n\n");
        let new = prepend_entry(old.as_bytes(), &entry).expect("prepend succeeds");
        assert!(new.content.ends_with(&old));
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &new.content)]);
        let target = snapshot(&[("foo.spec", SPEC_V1), ("foo.changes", &old)]);
        let report = validate(
            &local,
            Some(&target),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| { f.rule == crate::changelog::validate::Rule::ChangesFileFormat }),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn prepend_entry_adds_a_missing_final_newline() {
        let sep = "-".repeat(67);
        let old = format!("{sep}\nWed May 27 16:31:48 UTC 2026 - Jane <jane@example.com>\n\n- Old");
        let entry =
            format!("{sep}\nThu May 28 10:00:00 UTC 2026 - Jane <jane@example.com>\n\n- New\n\n");
        let new = prepend_entry(old.as_bytes(), &entry).expect("prepend succeeds");
        assert!(new.content.starts_with(&entry));
        assert_single_trailing_newline(&new.content, "- Old");
        assert_passes_changes_file_format_end_of_file(&new.content);
    }

    #[test]
    fn prepend_entry_keeps_a_meego_style_old_entry() {
        // A Meego-style old entry: separator plus a header with no
        // ` - ` separator and no time. Prepend never parses old
        // entries, so the foreign style survives as a suffix — the
        // commit gate is what judges it (entry-sequence), not the prepend.
        let sep = "-".repeat(67);
        let old = format!(
            "{sep}\nSat Apr 14 2007 Tobias Blomberg <t@example.com>\n\n- Old Meego change\n\n"
        );
        let entry =
            format!("{sep}\nThu May 28 10:00:00 UTC 2026 - Jane <jane@example.com>\n\n- New\n\n");
        let new = prepend_entry(old.as_bytes(), &entry).expect("prepend succeeds");
        assert!(new.content.starts_with(&entry));
        assert_trailing_blank_line(&new.content, "- Old Meego change");
        assert_eq!(new.source_encoding, None);
    }

    #[test]
    fn prepend_entry_keeps_a_separator_less_meego_file() {
        // The pure Meego shape: no separators at all, entries start
        // with a short `* Day Mon DD YYYY Name` line. The new entry
        // supplies the only separator, so the count rises from zero
        // to one and the whole old file survives as the suffix.
        let sep = "-".repeat(67);
        let old = "* Sat Apr 14 2007 Tobias Blomberg <t@example.com>\n- Old Meego change\n\n* Fri Apr 13 2007 Tobias Blomberg <t@example.com>\n- Older change\n\n";
        let entry =
            format!("{sep}\nThu May 28 10:00:00 UTC 2026 - Jane <jane@example.com>\n\n- New\n\n");
        let new = prepend_entry(old.as_bytes(), &entry).expect("prepend succeeds");
        assert!(new.content.starts_with(&entry));
        assert_trailing_blank_line(&new.content, "- Older change");
        assert_eq!(new.source_encoding, None);
    }

    #[test]
    fn wrap_bullet_wraps_at_67() {
        let lines = wrap_bullet(
            "Fix a very long crash in the parser that runs past sixty-seven characters for sure",
            "- ",
            "  ",
        );
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|line| line.chars().count() <= 67));
        assert!(lines[0].starts_with("- "));
    }

    fn messages(messages: &[&str]) -> Vec<String> {
        messages.iter().map(|message| message.to_string()).collect()
    }

    #[test]
    fn message_renders_as_a_bullet_and_clears_the_summary_slot() {
        // No target, no news: without a message the draft carries
        // the summarize TODO slot; with one, the slot is replaced
        // by the message bullet and the draft is complete.
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["Fix the parser crash"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("  * Fix the parser crash"));
        assert!(!generated.entry.contains("TODO"));
        assert_eq!(generated.slots, 0);
        assert!(!generated.needs_detail);
    }

    #[test]
    fn message_multiline_newlines_become_continuation_lines() {
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["First line\nsecond line here"]),
        )
        .expect("generation runs");
        assert!(
            generated
                .entry
                .contains("  * First line\n    second line here\n")
        );
        // One bullet in the parser's model: the continuation joins
        // it, it does not start a second bullet.
        let file = parse_changes(&generated.entry);
        assert_eq!(file.entries.len(), 1);
        assert_eq!(file.entries[0].bullets().len(), 2);
        assert!(
            file.entries[0].bullets()[1]
                .1
                .contains("First line second line here")
        );
    }

    #[test]
    fn message_long_lines_wrap_at_67() {
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&[
                "Fix a very long crash in the parser that runs past sixty-seven characters for sure",
            ]),
        )
        .expect("generation runs");
        assert!(
            generated
                .entry
                .lines()
                .all(|line| line.chars().count() <= 67)
        );
        assert!(
            generated
                .entry
                .contains("  * Fix a very long crash in the parser that runs past")
        );
    }

    #[test]
    fn message_repeatable_gives_separate_bullets_in_order() {
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["First bullet", "Second bullet"]),
        )
        .expect("generation runs");
        assert!(
            generated
                .entry
                .contains("  * First bullet\n  * Second bullet\n")
        );
    }

    #[test]
    fn message_leading_marker_is_stripped_not_doubled() {
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["- Fix it", "* Also this", "+ Third"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("  * Fix it\n"));
        assert!(generated.entry.contains("  * Also this\n"));
        assert!(generated.entry.contains("  * Third\n"));
        assert!(!generated.entry.contains("- - "));
        assert!(!generated.entry.contains("\n* "));
        assert!(!generated.entry.contains("\n+ "));
        // A marker on a continuation line is stripped too: the
        // marker check in `bullets()` runs before the indent
        // check, so an indented `- ` line would split the bullet.
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["Fix foo\n- Fix bar"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("  * Fix foo\n    Fix bar\n"));
    }

    #[test]
    fn message_bullets_trims_leading_and_trailing_blank_lines() {
        let lines = message_bullets("\n\nFix it\n\n");
        assert_eq!(lines, vec!["- Fix it".to_string()]);
        // Interior blank lines stay: paragraph breaks.
        let lines = message_bullets("First\n\nSecond");
        assert_eq!(
            lines,
            vec!["- First".to_string(), String::new(), "  Second".to_string()]
        );
        // All blank renders to nothing.
        assert!(message_bullets("\n\n").is_empty());
    }

    #[test]
    fn message_bullets_strips_control_characters() {
        let lines = message_bullets("Fix it\u{1b}[31m red");
        assert!(lines.iter().all(|line| !line.contains('\u{1b}')));
        assert!(lines[0].contains("Fix it"));
        // A bidi mark is stripped too.
        let lines = message_bullets("Fix\u{202e} it");
        assert!(lines.iter().all(|line| !line.contains('\u{202e}')));
        // A tab is whitespace the wrapper treats as a space, never
        // an escape.
        let lines = message_bullets("Fix\tit");
        assert_eq!(lines, vec!["- Fix it".to_string()]);
    }

    #[test]
    fn message_blank_line_is_a_paragraph_break_within_the_bullet() {
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["Para one.\n\nPara two."]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("  * Para one.\n\n    Para two.\n"));
        // The parser joins over the blank line: still one bullet.
        let file = parse_changes(&generated.entry);
        assert_eq!(file.entries[0].bullets().len(), 2);
        assert!(
            file.entries[0].bullets()[1]
                .1
                .contains("Para one. Para two.")
        );
    }

    #[test]
    fn message_replaces_the_highlights_slot_when_news_exists() {
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("Version:        1.0", "Version:        2.0");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &messages(&["Rework the parser error path"]),
        )
        .expect("generation runs");
        assert!(generated.news_found);
        assert!(generated.entry.contains("  * Rework the parser error path"));
        assert!(!generated.entry.contains("Upstream highlights"));
        assert!(!generated.entry.contains("Fix a crash"));
        assert!(!generated.entry.contains("TODO"));
        assert_eq!(generated.slots, 0);
        assert!(!generated.needs_detail);
    }

    #[test]
    fn message_does_not_clear_reason_slots() {
        // A patch add carries a `reason: TODO` slot, which is
        // item-specific: the message satisfies the message part
        // (no needs-detail), but `--write` still refuses on the
        // unfilled slot.
        let target = snapshot(&[
            ("foo.spec", SPEC_V1),
            ("foo-1.0.tar.gz", "binary"),
            ("old.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC_V2),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
        ]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["Rework the parser error path"]),
        )
        .expect("generation runs");
        assert!(!generated.needs_detail);
        assert!(generated.slots > 0);
        assert!(generated.entry.contains("reason: TODO"));
    }

    #[test]
    fn message_entry_validates_clean() {
        // The generated entry with a message, written to a fresh
        // `.changes` file the way `--write` writes it, passes the
        // V-rules.
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&[
                "Fix the parser crash\nacross two lines",
                "Add the new subcommand",
            ]),
        )
        .expect("generation runs");
        let written_content = prepend_entry(b"", &generated.entry)
            .expect("prepend onto an empty file runs")
            .content;
        assert!(written_content.ends_with("\n\n") && !written_content.ends_with("\n\n\n"));
        let written = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &written_content)]);
        let report = validate(
            &written,
            None,
            &ValidateOptions {
                entries: 1,
                news_section: None,
                ..Default::default()
            },
        );
        assert!(report.passed(), "findings: {:?}", report.findings);
    }

    #[test]
    fn message_bullets_of_empty_text_has_no_bullet_lines() {
        // The CLI refuses these; the renderer itself never
        // invents a bullet from blank lines or a bare marker.
        assert!(
            message_bullets("")
                .iter()
                .all(|line| line.trim().is_empty())
        );
        assert!(
            message_bullets("   ")
                .iter()
                .all(|line| line.trim().is_empty())
        );
        assert!(
            message_bullets("* ")
                .iter()
                .all(|line| line.trim().is_empty())
        );
        assert!(
            message_bullets("\n\n")
                .iter()
                .all(|line| line.trim().is_empty())
        );
    }

    /// One `.changes` entry documenting `version`: the newest
    /// entry of a package already at that version.
    fn changes_at(version: &str) -> String {
        format!(
            "{}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to {version}\n\n",
            "-".repeat(67)
        )
    }

    #[test]
    fn version_is_new_reads_the_local_changes_file() {
        let at_v2 = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes_at("2.0"))]);
        assert!(!version_is_new(&at_v2, None));
        let at_v1 = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes_at("1.0"))]);
        assert!(version_is_new(&at_v1, None));
        let no_changes = snapshot(&[("foo.spec", SPEC_V2)]);
        assert!(version_is_new(&no_changes, None));
        // A later hotfix entry for the same version still names
        // it through the older Update bullet.
        let hotfix = snapshot(&[
            ("foo.spec", SPEC_V2),
            (
                "foo.changes",
                &format!(
                    "{}\nWed May 28 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- fix bug122\n\n{}",
                    "-".repeat(67),
                    changes_at("2.0")
                ),
            ),
        ]);
        assert!(!version_is_new(&hotfix, None));
    }

    #[test]
    fn version_is_new_documented_base_covers_a_snapshot_suffix() {
        // The spec carries a snapshot suffix on the documented
        // base version: the base is already documented, so a
        // no-target generate stays a flat bullet instead of
        // re-emitting the version header on every hotfix.
        let spec_snapshot =
            SPEC_V2.replace("Version:        2.0", "Version:        2.0+git20260101");
        let local = snapshot(&[
            ("foo.spec", &spec_snapshot),
            ("foo.changes", &changes_at("2.0")),
        ]);
        assert!(!version_is_new(&local, None));
        // A date-only snapshot suffix is the same shape.
        let spec_dated = SPEC_V2.replace("Version:        2.0", "Version:        2.0+20260101");
        let local_dated = snapshot(&[
            ("foo.spec", &spec_dated),
            ("foo.changes", &changes_at("2.0")),
        ]);
        assert!(!version_is_new(&local_dated, None));
        // A prose `v` on the spec version names the same base.
        let spec_v_snapshot =
            SPEC_V2.replace("Version:        2.0", "Version:        v2.0+git20260101");
        let local_v = snapshot(&[
            ("foo.spec", &spec_v_snapshot),
            ("foo.changes", &changes_at("2.0")),
        ]);
        assert!(!version_is_new(&local_v, None));
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["fix bug126"]),
        )
        .expect("generation runs");
        assert!(
            generated.entry.contains("- fix bug126"),
            "entry: {}",
            generated.entry
        );
        assert!(
            !generated.entry.contains("Update to"),
            "entry: {}",
            generated.entry
        );
        // A genuinely different documented version still heads
        // the entry with the full spec version.
        let local = snapshot(&[
            ("foo.spec", &spec_snapshot),
            ("foo.changes", &changes_at("1.0")),
        ]);
        assert!(version_is_new(&local, None));
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["fix bug126"]),
        )
        .expect("generation runs");
        assert!(
            generated
                .entry
                .contains("- Update to version 2.0+git20260101:"),
            "entry: {}",
            generated.entry
        );
        // The documented base must end at a component boundary:
        // a longer numeric component is a different release.
        for version in ["2.01", "2.0.1"] {
            let spec =
                SPEC_V2.replace("Version:        2.0", &format!("Version:        {version}"));
            let local = snapshot(&[("foo.spec", &spec), ("foo.changes", &changes_at("2.0"))]);
            assert!(version_is_new(&local, None), "version {version}");
        }
    }

    #[test]
    fn version_is_new_recognises_a_version_documented_without_update_to() {
        for bullet in [
            "- Testpkg 2.0:",
            "- Testpkg 2.0: ",
            "- Version 2.0",
            "- GNU Hello 2.0:",
        ] {
            let changes = format!(
                "{}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n{bullet}\n\n",
                "-".repeat(67)
            );
            let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes)]);
            assert!(!version_is_new(&local, None), "bullet {bullet}");
        }
        // With a message the entry carries only the message.
        let changes = format!(
            "{}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Testpkg 2.0:\n\n",
            "-".repeat(67)
        );
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes)]);
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["fix bug124"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- fix bug124"));
        assert!(!generated.entry.contains("Update to"));
        // Without a message there is nothing to generate.
        let err = generate(&local, None, "Jane Packager <jane@example.com>", None, &[])
            .expect_err("nothing to generate");
        assert!(err.context.contains("nothing to generate"));
    }

    #[test]
    fn version_is_new_treats_a_v_prefixed_spec_as_the_same_release() {
        // The spec `Version: v2.0` and the target spec `Version:
        // 2.0` name the same release — the generator must agree
        // with the validator, which compares VersionKeys.
        let spec_v = SPEC_V2.replace("Version:        2.0", "Version:        v2.0");
        let local = snapshot(&[("foo.spec", &spec_v)]);
        let target = snapshot(&[("foo.spec", SPEC_V2)]);
        assert!(!version_is_new(&local, Some(&target)));
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let target = snapshot(&[("foo.spec", &spec_v)]);
        assert!(!version_is_new(&local, Some(&target)));
    }

    #[test]
    fn version_is_new_normalises_both_sides_of_a_documented_version() {
        // A bullet documenting `v2.0` or `2.0!` names the spec's
        // `2.0`: the prose side and the spec side compare by the
        // same key.
        for bullet in [
            "- Update to v2.0",
            "- Update to 2.0!",
            "- Update to 2.0?",
            "- Testpkg v2.0:",
        ] {
            let changes = format!(
                "{}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n{bullet}\n\n",
                "-".repeat(67)
            );
            let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes)]);
            assert!(!version_is_new(&local, None), "bullet {bullet}");
        }
    }

    #[test]
    fn update_bullet_version_normalises_like_the_claim_reader() {
        assert_eq!(
            update_bullet_version("- Update to v2.0").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            update_bullet_version("- Update to 2.0!").as_deref(),
            Some("2.0")
        );
        assert_eq!(update_bullet_version("- Foo 2.0!:").as_deref(), Some("2.0"));
        assert_eq!(
            update_bullet_version("- Testpkg v2.0:").as_deref(),
            Some("2.0")
        );
    }

    #[test]
    fn version_is_new_ignores_prose_about_a_version() {
        // Prose about a version is not a record of it.
        let changes = format!(
            "{}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Version 2.0 branch is EOL\n\n",
            "-".repeat(67)
        );
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes)]);
        assert!(version_is_new(&local, None));
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["fix bug125"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 2.0:"));
        // A lone generic header word is prose too: it must not
        // record the version as baseline and suppress the Update-to.
        let changes = format!(
            "{}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Release 2.0:\n\n",
            "-".repeat(67)
        );
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes)]);
        assert!(version_is_new(&local, None));
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["fix bug125"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 2.0:"));
    }

    #[test]
    fn update_bullet_version_keeps_the_version_verbatim() {
        assert_eq!(
            update_bullet_version("- Update to 2.0-RC1").as_deref(),
            Some("2.0-RC1")
        );
        // The marker matches case-insensitively; the version does
        // not change case.
        assert_eq!(
            update_bullet_version("- UPDATED TO 2.0-rc1").as_deref(),
            Some("2.0-rc1")
        );
        assert_eq!(
            update_bullet_version("- Updated to version 2.0").as_deref(),
            Some("2.0")
        );
        // A digit-led token still counts, even a bare year.
        assert_eq!(
            update_bullet_version("- Update to 2026").as_deref(),
            Some("2026")
        );
        // The first token after the marker must read as a version.
        assert_eq!(update_bullet_version("- Update to release 2026"), None);
        assert_eq!(update_bullet_version("- Fix a crash"), None);
    }

    #[test]
    fn update_bullet_version_recognises_named_and_version_forms() {
        assert_eq!(
            update_bullet_version("- Testpkg 1.0:").as_deref(),
            Some("1.0")
        );
        assert_eq!(
            update_bullet_version("- GNU Hello 2.12.3:").as_deref(),
            Some("2.12.3")
        );
        assert_eq!(
            update_bullet_version("- Version 1.0").as_deref(),
            Some("1.0")
        );
        assert_eq!(
            update_bullet_version("- Version 2.0-RC1").as_deref(),
            Some("2.0-RC1")
        );
        // A one-token name reads as a name even lowercase.
        assert_eq!(update_bullet_version("- foo 2.0:").as_deref(), Some("2.0"));
        // Trailing whitespace after the colon still documents the version.
        assert_eq!(
            update_bullet_version("- Testpkg 2.0: ").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            update_bullet_version("- Testpkg 2.0:\t").as_deref(),
            Some("2.0")
        );
        // A lone generic header word is prose, not a package name.
        assert_eq!(update_bullet_version("- Release 2.0:"), None);
        assert_eq!(update_bullet_version("- Changes 2.4:"), None);
        // The multi-token residual still reads as a version: the shapes are identical.
        assert_eq!(
            update_bullet_version("- Release Notes 2.0:").as_deref(),
            Some("2.0")
        );
        // Prose about a version is not a record of it.
        assert_eq!(update_bullet_version("- Version 2.0 branch is EOL"), None);
        assert_eq!(update_bullet_version("- See section 2.0:"), None);
        assert_eq!(update_bullet_version("- Changes in 2.0:"), None);
        assert_eq!(update_bullet_version("- Fix bug 1234:"), None);
        assert_eq!(update_bullet_version("- 2.0:"), None);
        assert_eq!(update_bullet_version("- 2026:"), None);
        // No trailing colon and no `Version` form: not a documented version.
        assert_eq!(update_bullet_version("- Fix the crash in 2.0"), None);
        assert_eq!(update_bullet_version("- Fix a crash"), None);
    }

    #[test]
    fn uppercase_version_hotfix_is_not_new() {
        // A `.changes` entry documenting `2.0-RC1` is a hotfix, not
        // a new release: the version stays verbatim (never lowercased
        // to `2.0-rc1`), so no spurious `- Update to` line or NEWS
        // demand follows; the hotfix just carries its message.
        let spec_rc = SPEC_V2.replace("Version:        2.0", "Version:        2.0-RC1");
        let local = snapshot(&[
            ("foo.spec", &spec_rc),
            ("foo.changes", &changes_at("2.0-RC1")),
        ]);
        assert!(!version_is_new(&local, None));
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["fix bug124"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- fix bug124"));
        assert!(!generated.entry.contains("Update to"));
        assert!(!generated.entry.contains("TODO"));
    }

    #[test]
    fn version_baseline_prefers_the_chosen_specs_changes_file() {
        // Multibuild tree: the alphabetically-first changes file
        // belongs to another subpackage. The baseline must come
        // from the chosen spec's own changes file.
        let local = snapshot(&[
            ("foo.spec", SPEC_V2),
            ("zzz.spec", SPEC_V1),
            ("aaa.changes", &changes_at("1.0")),
            ("foo.changes", &changes_at("2.0")),
        ]);
        assert!(!version_is_new(&local, None));
    }

    #[test]
    fn version_baseline_falls_back_to_name_order_without_a_match() {
        // No changes file matches the chosen spec's stem: the
        // first file in name order still supplies the baseline.
        let local = snapshot(&[("foo.spec", SPEC_V2), ("bar.changes", &changes_at("1.0"))]);
        assert!(version_is_new(&local, None));
    }

    #[test]
    fn unchanged_version_with_message_carries_only_the_message() {
        // Hotfix shape: spec 2.0, `.changes` already at 2.0, NEWS
        // tarball for 2.0 present, no target. The version is not
        // new, so no version line, no NEWS extraction, no slot —
        // the entry just carries the message.
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes_at("2.0"))]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            Some(&news),
            &messages(&["fix bug123"]),
        )
        .expect("generation runs");
        assert!(!generated.news_found);
        assert!(generated.entry.contains("- fix bug123"));
        assert!(!generated.entry.contains("Update to"));
        assert!(!generated.entry.contains("Fix a crash"));
        assert!(!generated.entry.contains("TODO"));
        assert_eq!(generated.slots, 0);
        assert!(!generated.needs_detail);
    }

    #[test]
    fn unchanged_version_without_message_or_diff_is_nothing_to_generate() {
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes_at("2.0"))]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        let err = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            Some(&news),
            &[],
        )
        .expect_err("nothing to generate");
        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert!(
            err.context.contains("nothing to generate"),
            "{}",
            err.context
        );
    }

    #[test]
    fn unchanged_version_with_target_diff_keeps_patch_lines() {
        // Same version on both sides, a patch added: the patch
        // lines still describe the change, and their `reason: TODO`
        // slots still stand — the message satisfies the message
        // part only.
        const SPEC_V2_OLD_PATCH: &str = "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        foo-2.0.tar.gz\nPatch0:         old.patch\nBuildRequires:  pkgconfig\n%changelog\n";
        let target = snapshot(&[
            ("foo.spec", SPEC_V2_OLD_PATCH),
            ("foo-2.0.tar.gz", "binary"),
            ("old.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC_V2),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
        ]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["fix bug123"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Add new.patch"));
        assert!(generated.entry.contains("- Drop old.patch"));
        assert!(generated.entry.contains("- fix bug123"));
        assert!(!generated.entry.contains("Update to"));
        assert!(!generated.needs_detail);
        assert_eq!(generated.slots, 2);
        assert!(generated.entry.contains("reason: TODO"));
    }

    #[test]
    fn version_bump_without_target_still_extracts_news() {
        // The bump shape for the no-target path: spec 2.0,
        // `.changes` still at 1.0. The version is new, so the
        // version line and the NEWS slot stand as before.
        let local = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &changes_at("1.0"))]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        let generated = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            Some(&news),
            &[],
        )
        .expect("generation runs");
        assert!(generated.news_found);
        assert!(generated.entry.contains("- Update to version 2.0:"));
        assert!(
            generated
                .entry
                .contains("Upstream highlights (TODO: distill")
        );
        assert!(generated.entry.contains("Fix a crash"));
        assert!(generated.needs_detail);
        assert!(generated.slots >= 1);
    }

    #[test]
    fn generate_nests_the_update_group_under_a_version_header() {
        // The mangled-entry shape, fixed: one version header with nested
        // sub-bullets, no tarball lines, and the draft passes the
        // validator's format checks.
        let target = snapshot(&[
            ("foo.spec", SPEC_V1),
            ("foo-1.0.tar.gz", "binary"),
            ("old.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC_V2),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
        ]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &messages(&["Fix the parser crash"]),
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 2.0:"));
        assert!(generated.entry.contains("  * Add new.patch"));
        assert!(generated.entry.contains("  * Drop old.patch"));
        assert!(generated.entry.contains("  * Add BuildRequires: pkgconfig"));
        assert!(
            generated
                .entry
                .contains("  * Change License: MIT -> GPL-3.0-only")
        );
        assert!(generated.entry.contains("  * Fix the parser crash"));
        assert!(!generated.entry.contains("tar.gz"));
        // The draft, written the way `--write` writes it, passes
        // the format checks — the generator's output is valid input
        // for its own validator.
        use crate::changelog::validate::Rule;
        let written = prepend_entry(changes_at("1.0").as_bytes(), &generated.entry)
            .expect("prepend runs")
            .content;
        let written = snapshot(&[("foo.spec", SPEC_V2), ("foo.changes", &written)]);
        let report = validate(&written, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn generate_skips_the_tarball_rename() {
        // A version bump whose only file change is the tarball
        // rename: the version line is the record of it.
        const SPEC_V1_TAR: &str = "Name:           foo\nVersion:        1.0\nLicense:        MIT\nSource0:        foo-1.0.tar.zst\n%changelog\n";
        const SPEC_V2_TAR: &str = "Name:           foo\nVersion:        2.0\nLicense:        MIT\nSource0:        foo-2.0.tar.zst\n%changelog\n";
        let target = snapshot(&[("foo.spec", SPEC_V1_TAR), ("foo-1.0.tar.zst", "binary")]);
        let local = snapshot(&[("foo.spec", SPEC_V2_TAR), ("foo-2.0.tar.zst", "binary")]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 2.0:"));
        assert!(!generated.entry.contains("tar.zst"));
        assert!(
            generated
                .entry
                .contains("TODO: summarize the upstream changes")
        );
        assert_eq!(generated.slots, 1);
    }

    #[test]
    fn generate_lists_the_tarball_change_when_the_versions_are_rpm_equal() {
        // `v2.0` and `2.0` are the same release under the one RPM
        // ordering, so there is no version line to record the
        // rename — and `rename_versions` must agree with
        // `version_is_new`: a raw string comparison (`v2.0` !=
        // `2.0`) still skipped both halves, and the tarball change
        // vanished from the entry entirely.
        const SPEC_V2_TAR: &str = "Name:           foo\nVersion:        2.0\nLicense:        MIT\nSource0:        foo-2.0.tar.zst\n%changelog\n";
        const SPEC_VV2_TAR: &str = "Name:           foo\nVersion:        v2.0\nLicense:        MIT\nSource0:        foo-v2.0.tar.zst\n%changelog\n";
        let target = snapshot(&[("foo.spec", SPEC_VV2_TAR), ("foo-v2.0.tar.zst", "binary")]);
        let local = snapshot(&[("foo.spec", SPEC_V2_TAR), ("foo-2.0.tar.zst", "binary")]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(!generated.entry.contains("- Update to version"));
        assert!(generated.entry.contains("- Add foo-2.0.tar.zst"));
        assert!(generated.entry.contains("- Drop foo-v2.0.tar.zst"));
    }

    #[test]
    fn generate_refuses_a_message_with_a_denylisted_signal_phrasing() {
        // Signal handling is fixed, never documented: a `-m`
        // message carrying a denylisted phrasing is refused at
        // generation time.
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        let err = generate(
            &local,
            None,
            "Jane Packager <jane@example.com>",
            None,
            &messages(&[
                "Fix the parser crash",
                "a SIGTERM cuts the run off the same way",
            ]),
        )
        .expect_err("a message with a denylisted phrasing is refused");
        assert!(
            err.context.contains("sigterm cuts the run off"),
            "error: {err:?}"
        );
        assert!(err.context.contains("never documented"));
        // The closest documenting variants, not just the incident
        // wording.
        for bad in [
            "SIGTERM terminates the run",
            "SIGTERM kills the run",
            "SIGTERM ends the run",
            "SIGTERM stops the run",
        ] {
            let err = generate(
                &local,
                None,
                "Jane Packager <jane@example.com>",
                None,
                &messages(&["Fix the parser crash", bad]),
            )
            .expect_err("a message with a denylisted phrasing is refused");
            assert!(err.context.contains("never documented"), "error: {err:?}");
        }
    }

    #[test]
    fn generate_accepts_messages_without_a_denylisted_signal_phrasing() {
        // A fix wording, domain vocabulary, and a patch filename
        // carry no denylisted phrasing — none is refused.
        let local = snapshot(&[("foo.spec", SPEC_V2)]);
        for message in [
            "Fix SIGTERM cutting the run off",
            "Fix SIGTERM handling so the run completes",
            "Fix signal strength reporting in the wifi driver",
            "Add signal-handler.patch",
            "Handle signals from the worker thread",
            "Refresh signal-handler.patch for the new release",
        ] {
            let generated = generate(
                &local,
                None,
                "Jane Packager <jane@example.com>",
                None,
                &messages(&[message]),
            )
            .expect("generation runs");
            assert!(generated.entry.contains(message));
        }
    }

    #[test]
    fn generate_skips_the_tarball_rename_with_a_digit_suffixed_package() {
        // A whole-filename replace swaps the `2` in `foo2` too, so
        // the drop half of this rename never matched its
        // counterpart and shipped as tarball noise. The swap is
        // component-bounded now: both halves are skipped.
        const SPEC_V2_FOO2: &str = "Name:           foo2\nVersion:        2\nLicense:        MIT\nSource0:        foo2-2.tar.gz\n%changelog\n";
        const SPEC_V3_FOO2: &str = "Name:           foo2\nVersion:        3\nLicense:        MIT\nSource0:        foo2-3.tar.gz\n%changelog\n";
        let target = snapshot(&[("foo2.spec", SPEC_V2_FOO2), ("foo2-2.tar.gz", "binary")]);
        let local = snapshot(&[("foo2.spec", SPEC_V3_FOO2), ("foo2-3.tar.gz", "binary")]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 3:"));
        assert!(!generated.entry.contains("foo2-2.tar.gz"));
        assert!(!generated.entry.contains("foo2-3.tar.gz"));
        assert!(
            generated
                .entry
                .contains("TODO: summarize the upstream changes")
        );
        assert_eq!(generated.slots, 1);
    }

    #[test]
    fn swap_version_component_swaps_only_the_first_component() {
        assert_eq!(swap_version_component("foo2-2", "2", "3"), "foo2-3");
        assert_eq!(swap_version_component("foo-2-2", "2", "3"), "foo-3-2");
        assert_eq!(swap_version_component("foo-2.0", "2.0", "1.0"), "foo-1.0");
        assert_eq!(swap_version_component("foo-2.0", "2", "3"), "foo-2.0");
        assert_eq!(swap_version_component("foo2-2", "3", "2"), "foo2-2");
        // A dotted version is the prefix of a longer dotted release.
        assert_eq!(
            swap_version_component("foo-2.0.1", "2.0", "3.0"),
            "foo-3.0.1"
        );
    }

    #[test]
    fn generate_skips_the_tarball_rename_across_a_suffix_change() {
        // A rename that also changes the compression is the same
        // rename: the validator flags the add by stem, so the
        // generator skips it the same way.
        const SPEC_V1_GZ: &str = "Name:           foo\nVersion:        1.0\nLicense:        MIT\nSource0:        foo-1.0.tar.gz\n%changelog\n";
        const SPEC_V2_XZ: &str = "Name:           foo\nVersion:        2.0\nLicense:        MIT\nSource0:        foo-2.0.tar.xz\n%changelog\n";
        let target = snapshot(&[("foo.spec", SPEC_V1_GZ), ("foo-1.0.tar.gz", "binary")]);
        let local = snapshot(&[("foo.spec", SPEC_V2_XZ), ("foo-2.0.tar.xz", "binary")]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 2.0:"));
        assert!(!generated.entry.contains("tar.gz"));
        assert!(!generated.entry.contains("tar.xz"));
        assert!(
            generated
                .entry
                .contains("TODO: summarize the upstream changes")
        );
        assert_eq!(generated.slots, 1);
    }

    #[test]
    fn generate_skips_the_tarball_rename_with_a_dotted_release() {
        // The tarball carries a longer dotted release than the spec
        // version (2.0.1 packaged as 2.0): the rename still reads,
        // because a dotted version swaps as the dot-prefix of the
        // longer dotted release.
        const SPEC_V1_DOT: &str = "Name:           foo\nVersion:        2.0\nLicense:        MIT\nSource0:        foo-2.0.1.tar.gz\n%changelog\n";
        const SPEC_V2_DOT: &str = "Name:           foo\nVersion:        3.0\nLicense:        MIT\nSource0:        foo-3.0.1.tar.gz\n%changelog\n";
        let target = snapshot(&[("foo.spec", SPEC_V1_DOT), ("foo-2.0.1.tar.gz", "binary")]);
        let local = snapshot(&[("foo.spec", SPEC_V2_DOT), ("foo-3.0.1.tar.gz", "binary")]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(generated.entry.contains("- Update to version 3.0:"));
        assert!(!generated.entry.contains("tar.gz"));
        assert!(
            generated
                .entry
                .contains("TODO: summarize the upstream changes")
        );
        assert_eq!(generated.slots, 1);
    }

    #[test]
    fn generate_packaging_only_change_stays_flat() {
        // No version change, no header to nest under: the
        // mechanical lines stay flat first-level bullets.
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("License:        MIT", "License:        GPL-3.0-only");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &[],
        )
        .expect("generation runs");
        assert!(
            generated
                .entry
                .contains("- Change License: MIT -> GPL-3.0-only")
        );
        assert!(!generated.entry.contains("Update to"));
        assert!(!generated.entry.contains("\n  * "));
    }

    #[test]
    fn todo_message_does_not_clear_needs_detail() {
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("Version:        1.0", "Version:        2.0");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        for message in [
            "TODO",
            "TODO: summarize the upstream changes",
            "- 1. TODO: summarize the upstream changes",
            "1. TODO: summarize the upstream changes",
        ] {
            let generated = generate(
                &local,
                Some(&target),
                "Jane Packager <jane@example.com>",
                Some(&news),
                &[message.to_string()],
            )
            .expect("generation runs");
            assert!(generated.needs_detail, "entry: {}", generated.entry);
            assert!(generated.slots >= 1, "entry: {}", generated.entry);
            assert!(
                generated.entry.contains("Upstream highlights"),
                "entry: {}",
                generated.entry
            );
            assert!(
                !generated.entry.lines().any(|line| line.trim() == "* TODO"),
                "entry: {}",
                generated.entry
            );
        }
        // A TODO marker beside real detail still leaves a slot.
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &["Fix a crash".to_string(), "TODO: fill in".to_string()],
        )
        .expect("generation runs");
        assert!(!generated.needs_detail, "entry: {}", generated.entry);
        assert!(generated.slots >= 1, "entry: {}", generated.entry);
        assert!(generated.entry.contains("Fix a crash"));
    }

    #[test]
    fn literal_todo_in_prose_is_detail_not_a_marker() {
        // Ordinary message text mentioning TODO is the human detail:
        // only a marker-shaped line (bare `TODO`, `TODO: ...`,
        // `reason: TODO`, or the upstream-highlights header) is an
        // unfilled slot. A substring test
        // discarded `-m "Remove stale TODO comments ..."` outright.
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("Version:        1.0", "Version:        2.0");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        for message in [
            "Remove stale TODO comments from the spec",
            "Document the TODO: marker syntax",
            "Explain the reason: TODO slot shape",
            "TODO comments are now documented",
        ] {
            let generated = generate(
                &local,
                Some(&target),
                "Jane Packager <jane@example.com>",
                Some(&news),
                &[message.to_string()],
            )
            .expect("generation runs");
            assert!(!generated.needs_detail, "entry: {}", generated.entry);
            assert_eq!(generated.slots, 0, "entry: {}", generated.entry);
            assert!(
                generated.entry.contains(message),
                "entry: {}",
                generated.entry
            );
            assert!(
                !generated.entry.contains("Upstream highlights"),
                "entry: {}",
                generated.entry
            );
        }
        // The upstream-highlights header is a slot shape too, by
        // the same shared predicate the validator judges with: as
        // a message it is not detail and leaves a slot.
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &["Upstream highlights (TODO: distill to the user-facing items; drop CI, test-only and non-Linux noise):".to_string()],
        )
        .expect("generation runs");
        assert!(generated.needs_detail, "entry: {}", generated.entry);
        assert!(generated.slots >= 1, "entry: {}", generated.entry);
        // A marker beside prose mentioning TODO is exactly one slot.
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &[
                "Remove stale TODO comments".to_string(),
                "TODO: fill in".to_string(),
            ],
        )
        .expect("generation runs");
        assert!(!generated.needs_detail, "entry: {}", generated.entry);
        assert_eq!(generated.slots, 1, "entry: {}", generated.entry);
        // A marker long enough to wrap is still only a marker: its
        // continuation line is not detail.
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &[
                "TODO: fill in the upstream summary with the user-facing items before filing"
                    .to_string(),
            ],
        )
        .expect("generation runs");
        assert!(generated.needs_detail, "entry: {}", generated.entry);
        assert!(
            generated.entry.contains("Upstream highlights"),
            "entry: {}",
            generated.entry
        );
        assert!(
            !generated.entry.contains("fill in the upstream"),
            "entry: {}",
            generated.entry
        );
    }

    #[test]
    fn wrapped_todo_prose_round_trips_through_the_validator() {
        // A prose message long enough to wrap `TODO:` onto a
        // continuation line is detail with no slot, and the entry
        // it renders validates without an unfilled-slot finding:
        // both sides judge the bullet joined over its
        // continuations, never the physical lines. Judging
        // physical lines, the validator flagged the continuation
        // as a slot in an entry `generate` had just cleared.
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("Version:        1.0", "Version:        2.0");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        use crate::changelog::validate::Rule;
        for message in [
            // Wraps with `TODO:` starting the continuation line.
            "Document the marker syntax used by the generator in full detail TODO: is how a slot starts",
            // The same prose with the break written into the
            // message: one bullet, judged joined.
            "Document the marker syntax\nTODO: is how a slot starts",
            "Explain the slot shape used by the generator\nreason: TODO",
        ] {
            let generated = generate(
                &local,
                Some(&target),
                "Jane Packager <jane@example.com>",
                Some(&news),
                &[message.to_string()],
            )
            .expect("generation runs");
            assert!(!generated.needs_detail, "entry: {}", generated.entry);
            assert_eq!(generated.slots, 0, "entry: {}", generated.entry);
            let written = snapshot(&[("foo.spec", &local_spec), ("foo.changes", &generated.entry)]);
            let report = validate(&written, None, &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryNeedsDetail),
                "message {message:?} entry: {} findings: {:?}",
                generated.entry,
                report.findings
            );
        }
        // The wrap really lands `TODO:` on a continuation line.
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &["Document the marker syntax used by the generator in full detail TODO: is how a slot starts".to_string()],
        )
        .expect("generation runs");
        assert!(
            generated.entry.contains("\n    TODO: is how a slot starts"),
            "entry: {}",
            generated.entry
        );
        // A marker-first message is a slot however its
        // continuations read: it clears nothing.
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &["TODO: summarize\nFix a crash".to_string()],
        )
        .expect("generation runs");
        assert!(generated.needs_detail, "entry: {}", generated.entry);
        assert!(generated.entry.contains("Upstream highlights"));
    }

    #[test]
    fn control_only_news_lines_do_not_consume_the_cap() {
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("Version:        1.0", "Version:        2.0");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let mut text = "## 2.0\n\n".to_string();
        for _ in 0..15 {
            text.push_str("\u{1b}[31m\u{202e}\u{200b}\n- \u{202e}\n");
        }
        text.push_str("- Fix a crash\n");
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text,
        };
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &[],
        )
        .expect("generation runs");
        assert!(
            generated.entry.contains("Fix a crash"),
            "entry: {}",
            generated.entry
        );
        assert!(
            !generated.entry.lines().any(|line| line.trim() == "*"),
            "entry: {}",
            generated.entry
        );
        assert!(wrap_bullet("\u{202e}", "  * ", "    ").is_empty());
    }

    #[test]
    fn non_detail_message_does_not_clear_needs_detail() {
        // A `-m` message the validator would not count as
        // substantive detail — a mechanical line, an update line,
        // a bare URL, a degenerate marker — must not clear
        // needs-detail or replace the highlights slot on the
        // generate side either: the two sides judge detail by
        // the one predicate.
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("Version:        1.0", "Version:        2.0");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        for message in [
            "Add fix.patch",
            "Update to 2.0",
            "https://example.com/release-notes",
            "1.",
            "Change License: MIT -> Apache-2.0",
            "-\ttodo: fill in",
            "todo : fill in",
            "Add fix.patch\nreason: TODO",
            // The slot is a middle continuation: detail after it
            // does not hide it, on either side.
            "Add fix.patch\nreason: TODO\nFix a crash",
            "1. Add fix.patch\nreason: TODO",
            "Add fix.patch\n1. reason: TODO",
        ] {
            let generated = generate(
                &local,
                Some(&target),
                "Jane Packager <jane@example.com>",
                Some(&news),
                &[message.to_string()],
            )
            .expect("generation runs");
            assert!(
                generated.needs_detail,
                "message {message:?} entry: {}",
                generated.entry
            );
            assert!(
                generated.entry.contains("Upstream highlights"),
                "message {message:?} entry: {}",
                generated.entry
            );
        }
        for message in [
            "No user-visible changes",
            "Add Requires: libfoo for the new parser backend",
            // A dot alone is no filename: a version-shaped or
            // parenthesised token is prose, not a mechanical line.
            "Add 1.3",
            "Add (foo.bar)",
            "Fix a crash",
        ] {
            let generated = generate(
                &local,
                Some(&target),
                "Jane Packager <jane@example.com>",
                Some(&news),
                &[message.to_string()],
            )
            .expect("generation runs");
            assert!(
                !generated.needs_detail,
                "message {message:?} entry: {}",
                generated.entry
            );
            assert_eq!(
                generated.slots, 0,
                "message {message:?} entry: {}",
                generated.entry
            );
            assert!(
                !generated.entry.contains("Upstream highlights"),
                "message {message:?} entry: {}",
                generated.entry
            );
        }
        // A tab after a message's bullet marker strips like a
        // space: never a double bullet in the entry.
        assert_eq!(message_bullets("-\tFix a crash"), ["- Fix a crash"]);
        assert_eq!(message_bullets("*\tFix a crash"), ["- Fix a crash"]);
        assert_eq!(message_bullets("+\tFix a crash"), ["- Fix a crash"]);
        assert_eq!(
            update_bullet_version("-\tUpdate\tto\t2.0").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            update_bullet_version("-\tVersion\t2.0").as_deref(),
            Some("2.0")
        );
        assert_eq!(update_bullet_version("-\tfoo 2.0:").as_deref(), Some("2.0"));
        // A non-detail message with no version change still
        // renders: it is the human's words, just not detail.
        let generated = generate(
            &target,
            Some(&target),
            "Jane Packager <jane@example.com>",
            None,
            &["Add fix.patch".to_string()],
        )
        .expect("generation runs");
        assert!(
            generated.entry.contains("- Add fix.patch"),
            "entry: {}",
            generated.entry
        );
        assert_eq!(generated.slots, 0, "entry: {}", generated.entry);
    }

    #[test]
    fn blank_message_does_not_clear_needs_detail() {
        let target = snapshot(&[("foo.spec", SPEC_V1)]);
        let local_spec = SPEC_V1.replace("Version:        1.0", "Version:        2.0");
        let local = snapshot(&[("foo.spec", &local_spec)]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix a crash\n".to_string(),
        };
        let generated = generate(
            &local,
            Some(&target),
            "Jane Packager <jane@example.com>",
            Some(&news),
            &["  \n- \n".to_string()],
        )
        .expect("generation runs");
        assert!(generated.needs_detail, "entry: {}", generated.entry);
        assert!(
            generated.entry.contains("Upstream highlights"),
            "entry: {}",
            generated.entry
        );
    }

    #[test]
    fn raw_fields_cannot_inject_entry_lines() {
        let target = snapshot(&[("foo.spec", SPEC_V1), ("foo-1.0.tar.gz", "binary")]);
        let local_spec = "Name:           foo\nVersion:        2.0\u{1b}[2J\nLicense:        MIT\u{1b}[2J\nSource0:        foo-2.0.tar.gz\nBuildRequires:  evil\u{1b}[2Jdep\n%changelog\n";
        let local = snapshot(&[
            ("foo.spec", local_spec),
            ("foo-2.0.tar.gz", "binary"),
            ("evil\n- injected.patch", "patch"),
            ("evil\u{1b}[2J\n- injected.txt", "data"),
        ]);
        let news = NewsSection {
            source_file: "NEWS".to_string(),
            text: "## 2.0\n\n- Fix \u{1b}[2J crash\u{202e}evil\n".to_string(),
        };
        let generated = generate(
            &local,
            Some(&target),
            "Evil\n- injected <evil@example.com>",
            Some(&news),
            &[],
        )
        .expect("generation runs");
        assert!(
            !generated.entry.contains('\u{1b}'),
            "entry: {:?}",
            generated.entry
        );
        assert!(
            !generated.entry.contains('\u{202e}'),
            "entry: {:?}",
            generated.entry
        );
        assert!(
            !generated
                .entry
                .lines()
                .any(|line| line == "- injected" || line.starts_with("- injected ")),
            "entry: {}",
            generated.entry
        );
        // The header is one physical line.
        let header = generated.entry.lines().nth(1).expect("header line");
        assert!(header.contains("Evil"), "header: {header}");
        assert!(header.contains("evil@example.com"), "header: {header}");
    }
}
