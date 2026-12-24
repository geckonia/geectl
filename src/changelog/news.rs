//! Upstream NEWS extraction from a source tarball.
//!
//! The tarball is on disk in the local checkout (the `changelog generate`
//! / entry-needs-detail source), so the extraction reads it with the `tar` command
//! instead of a new native dependency: `tar -tf` lists members,
//! `tar -xOf` extracts one to stdout. The whole lookup — the
//! listing and every candidate extraction — runs under one shared
//! time budget and a candidate cap, so hundreds of vendored
//! CHANGELOG files cannot each start another full archive scan;
//! a missing `tar`, a timeout, or an unreadable archive is
//! an explicit error, never an empty section — a failed lookup must
//! never read as good news (the caller reports entry-needs-detail as skipped with
//! the reason, and `generate` notes the missing news).

use crate::changelog::changes::ARCHIVE_SUFFIXES;
use crate::changelog::validate::archive_stem;
use crate::debug::{flatten_one_line, strip_terminal_controls};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::Duration;

/// The shared time budget for one NEWS lookup: the listing and
/// every candidate extraction together, never a fresh timeout
/// per candidate.
const TAR_TIMEOUT: Duration = Duration::from_secs(30);

/// How many NEWS candidates one lookup examines. Each extraction
/// is another scan of the archive, so the count is capped as well
/// as the time: an archive with hundreds of vendored CHANGELOG
/// files is refused explicitly once the budget is spent without a
/// section, never reported as carrying no NEWS. The preference
/// order (name, then shallowness) puts a real top-level NEWS
/// first, well inside the cap.
const MAX_NEWS_CANDIDATES: usize = 32;

/// Cap on a `tar` invocation's stdout/stderr: a hostile multi-GB
/// member must not OOM the CLI while the section cap waits downstream.
const MAX_TAR_OUTPUT: usize = 1 << 20;

/// Why the news lookup failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewsError {
    /// No `tar` on PATH.
    NoTar,
    /// The `tar` invocation timed out.
    Timeout,
    /// The archive could not be listed or read.
    Unreadable(String),
    /// A `tar` invocation produced more than the output cap.
    OutputTooLarge,
    /// More than one tarball carries the version exactly: picking
    /// by directory order would read the wrong NEWS.
    Ambiguous(String),
    /// The candidate budget ran out with candidates still
    /// unexamined and no section found: the archive may carry
    /// NEWS past the budget, so this is an error, not "no NEWS".
    BudgetExhausted(String),
}

impl std::fmt::Display for NewsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NewsError::NoTar => write!(f, "no tar command on PATH"),
            NewsError::Timeout => {
                write!(f, "tar timed out (shared NEWS extraction budget exhausted)")
            }
            NewsError::Unreadable(detail) => write!(f, "tarball unreadable: {detail}"),
            NewsError::OutputTooLarge => write!(f, "tar output exceeded the 1 MiB cap"),
            NewsError::Ambiguous(detail) => write!(f, "ambiguous tarballs: {detail}"),
            NewsError::BudgetExhausted(detail) => {
                write!(f, "NEWS extraction budget exhausted: {detail}")
            }
        }
    }
}

/// An extracted NEWS section for one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewsSection {
    /// The archive member the section came from.
    pub source_file: String,
    /// The section text (headings kept), trimmed.
    pub text: String,
}

/// Find the source tarball in a package directory: the `Source0`
/// value when it names a tarball on disk, else the one tarball
/// whose name carries the version as a whole component, else the
/// only tarball in the directory. An unreadable directory or
/// entry is an error, never "no tarball"; more than one exact
/// version match is refused as ambiguous instead of picking by
/// directory order. A substring is not a version: `1.0` matches
/// neither `foo-11.0.tar.gz` nor `foo-1.0.1.tar.gz`.
pub fn find_tarball(
    dir: &Path,
    version: &str,
    source0: Option<&str>,
) -> Result<Option<PathBuf>, NewsError> {
    // The shared archive list: a `.txz` / `.tbz2` / `.tar.lz` /
    // `.tar.lzma` source is a tarball here exactly as it is to the
    // changelog generator and the precommit gate, so its NEWS is
    // found. `.zip` is not in the list — `tar` cannot read it.
    let is_tarball = |name: &str| {
        let lower = name.to_lowercase();
        ARCHIVE_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix))
    };
    let entries = std::fs::read_dir(dir).map_err(|err| {
        NewsError::Unreadable(format!(
            "cannot list {}: {err}",
            flatten_one_line(&dir.display().to_string())
        ))
    })?;
    let mut tarballs: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            NewsError::Unreadable(format!(
                "cannot list {}: {err}",
                flatten_one_line(&dir.display().to_string())
            ))
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_tarball(&name) && entry.path().is_file() {
            tarballs.push(entry.path());
        }
    }
    tarballs.sort();
    if let Some(source0) = source0 {
        let base = source0.rsplit('/').next().unwrap_or(source0);
        if let Some(found) = tarballs
            .iter()
            .find(|path| path.file_name().map(|name| name == base).unwrap_or(false))
        {
            return Ok(Some(found.clone()));
        }
    }
    let exact: Vec<&PathBuf> = tarballs
        .iter()
        .filter(|path| {
            path.file_name()
                .map(|name| name_carries_version(&name.to_string_lossy(), version))
                .unwrap_or(false)
        })
        .collect();
    match exact.len() {
        1 => return Ok(Some(exact[0].clone())),
        0 => {}
        _ => {
            let names: Vec<String> = exact
                .iter()
                .map(|path| {
                    flatten_one_line(
                        &path
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    )
                })
                .collect();
            return Err(NewsError::Ambiguous(format!(
                "{} tarballs carry version {} exactly ({}); name the source in Source0",
                exact.len(),
                flatten_one_line(version),
                names.join(", ")
            )));
        }
    }
    if tarballs.len() == 1 {
        return Ok(tarballs.into_iter().next());
    }
    Ok(None)
}

/// Whether an archive name carries `version` exactly, as the
/// stem's final component: bounded before by `-`, `_`, the
/// stem's start, or a `v` prefix (`foo-v1.0.tar.gz`), and ending
/// the stem. An extension is a different version: `11.0`,
/// `1.0a`, `1.0.1`, `1.0-rc1`, `1.0.x`, and `1.0-src` are not
/// `1.0`. The archive suffix is stripped first, so a version
/// cannot match inside `.tar.gz`.
fn name_carries_version(name: &str, version: &str) -> bool {
    if version.is_empty() {
        return false;
    }
    let stem = archive_stem(name);
    let bytes = stem.as_bytes();
    let mut start = 0;
    while let Some(pos) = stem[start..].find(version) {
        let at = start + pos;
        let before_ok = at == 0
            || matches!(bytes[at - 1], b'-' | b'_')
            || (bytes[at - 1] == b'v' && (at == 1 || matches!(bytes[at - 2], b'-' | b'_')));
        let after = at + version.len();
        if before_ok && after == stem.len() {
            return true;
        }
        // Advance past the version's first character, never one
        // byte: a non-ASCII version's first char is multi-byte,
        // and slicing inside it panics.
        start = at + version.chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// The archive path as a `tar` argument: a path starting with `-`
/// would be parsed as an option, so it is prefixed `./` (the same
/// file). The path is the `-f` argument either way; the prefix only
/// removes the option reading.
fn tar_archive_arg(tarball: &Path) -> String {
    let path = tarball.to_string_lossy().into_owned();
    if path.starts_with('-') {
        format!("./{path}")
    } else {
        path
    }
}

/// List the members of a tarball, under the lookup's shared
/// deadline.
fn tar_list(tarball: &Path, deadline: std::time::Instant) -> Result<Vec<String>, NewsError> {
    let output = run_tar(&["-tf", &tar_archive_arg(tarball)], deadline)?;
    if !output.status.success() {
        return Err(NewsError::Unreadable(tar_stderr_detail(&output.stderr)));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect())
}

/// A failed `tar` invocation's stderr as an error detail: one
/// flattened line with terminal controls stripped. Stderr names
/// archive members, so it is attacker-influenced, and it is
/// multi-line by nature — raw, it injects lines and escapes
/// into whatever single-line slot reports the error.
fn tar_stderr_detail(stderr: &[u8]) -> String {
    flatten_one_line(String::from_utf8_lossy(stderr).trim())
}

/// Extract one member of a tarball to a string, under the
/// lookup's shared deadline.
fn tar_extract(
    tarball: &Path,
    member: &str,
    deadline: std::time::Instant,
) -> Result<String, NewsError> {
    // The member comes from `tar -tf` output, so it is
    // attacker-controlled: `--` ends option parsing before it, or a
    // member starting with `-` would be parsed as a flag.
    let output = run_tar(&["-xOf", &tar_archive_arg(tarball), "--", member], deadline)?;
    if !output.status.success() {
        return Err(NewsError::Unreadable(tar_stderr_detail(&output.stderr)));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Drain a pipe, keeping at most `MAX_TAR_OUTPUT` bytes: the kept
/// bytes plus whether more arrived (the caller errors on that).
/// Bytes past the cap are discarded but still read, so the child is
/// never blocked on a full pipe. A pipe error is propagated: the
/// partial bytes are never returned as a complete read.
fn drain_capped<R: Read>(pipe: Option<R>) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut total: usize = 0;
    let Some(mut pipe) = pipe else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "tar pipe is missing",
        ));
    };
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf.len() < MAX_TAR_OUTPUT {
                    let take = (MAX_TAR_OUTPUT - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok((buf, total > MAX_TAR_OUTPUT))
}

/// Run `tar` with the given arguments under the lookup's shared
/// deadline: a candidate starting after the deadline is a timeout
/// without spawning, and one still running at it is killed. The
/// output is drained on threads, capped at `MAX_TAR_OUTPUT`, so a
/// large member cannot deadlock the caller on a full pipe or OOM
/// it.
fn run_tar(args: &[&str], deadline: std::time::Instant) -> Result<std::process::Output, NewsError> {
    if std::time::Instant::now() >= deadline {
        return Err(NewsError::Timeout);
    }
    let mut child: Child = match crate::env::command("tar")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(NewsError::NoTar),
        Err(err) => return Err(NewsError::Unreadable(err.to_string())),
    };
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let stdout_drain = crate::env::spawn_thread(move || drain_capped(stdout.take()));
    let stderr_drain = crate::env::spawn_thread(move || drain_capped(stderr.take()));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // A panicked or failed stdout drain fails closed:
                // the partial bytes are never read as complete.
                let (stdout, stdout_truncated) = match stdout_drain.join() {
                    Ok(Ok(drained)) => drained,
                    Ok(Err(err)) => {
                        return Err(NewsError::Unreadable(format!(
                            "reading tar output failed: {err}"
                        )));
                    }
                    Err(_) => {
                        return Err(NewsError::Unreadable(
                            "reading tar output failed: the drain thread panicked".to_string(),
                        ));
                    }
                };
                let (stderr, _) = stderr_drain
                    .join()
                    .unwrap_or_else(|_| Ok((Vec::new(), false)))
                    .unwrap_or_default();
                // Only stdout is retained and parsed: a stderr flood
                // must not fail an otherwise good extraction.
                if stdout_truncated {
                    return Err(NewsError::OutputTooLarge);
                }
                return Ok(std::process::Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(NewsError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(NewsError::Unreadable(err.to_string())),
        }
    }
}

/// The NEWS-ish member names, in preference order. A shallow member
/// (fewer `/` components) wins over a deeper one with the same name.
fn news_candidates(members: &[String]) -> Vec<&String> {
    const NAMES: [&str; 12] = [
        "NEWS",
        "NEWS.md",
        "NEWS.txt",
        "NEWS.rst",
        "ChangeLog",
        "CHANGELOG",
        "CHANGELOG.md",
        "CHANGELOG.txt",
        "CHANGES",
        "CHANGES.md",
        "HISTORY",
        "HISTORY.md",
    ];
    let mut candidates: Vec<&String> = members
        .iter()
        .filter(|member| {
            let base = member.rsplit('/').next().unwrap_or(member);
            NAMES.contains(&base)
        })
        .collect();
    candidates.sort_by_key(|member| {
        let base = member.rsplit('/').next().unwrap_or(member);
        (
            NAMES
                .iter()
                .position(|name| *name == base)
                .unwrap_or(NAMES.len()),
            member.matches('/').count(),
        )
    });
    candidates
}

/// Extract the section for `version` from a tarball's NEWS file:
/// the heading naming the version, up to the next version heading.
/// `None` when the tarball has no NEWS file, or no section for this
/// version — the two cases are indistinguishable by design, and the
/// caller treats both as "no news found".
pub fn extract_news_section(
    tarball: &Path,
    version: &str,
) -> Result<Option<NewsSection>, NewsError> {
    extract_news_section_budgeted(
        tarball,
        version,
        std::time::Instant::now() + TAR_TIMEOUT,
        MAX_NEWS_CANDIDATES,
    )
}

/// `extract_news_section` under an explicit shared deadline and
/// candidate cap: the listing and every extraction draw on the
/// one deadline, and at most `max_candidates` candidates are
/// examined. Candidates past the cap with no section found are a
/// budget-exhaustion error, never a silent "no NEWS" — the section
/// may sit in a candidate the budget never reached.
fn extract_news_section_budgeted(
    tarball: &Path,
    version: &str,
    deadline: std::time::Instant,
    max_candidates: usize,
) -> Result<Option<NewsSection>, NewsError> {
    let members = tar_list(tarball, deadline)?;
    // Every candidate in preference order, inside the budget: the
    // preferred NEWS file may carry no section for this version
    // while a later ChangeLog does. A candidate that cannot be
    // extracted is an error, never skipped silently.
    let candidates = news_candidates(&members);
    for (examined, member) in candidates.iter().enumerate() {
        if examined >= max_candidates {
            return Err(NewsError::BudgetExhausted(format!(
                "examined {max_candidates} of {} NEWS candidates without finding a section for version {}; refusing to scan the rest",
                candidates.len(),
                flatten_one_line(version)
            )));
        }
        let member = (*member).clone();
        let text = tar_extract(tarball, &member, deadline)?;
        if let Some(section) = extract_version_section(&text, version) {
            return Ok(Some(NewsSection {
                source_file: member,
                text: section,
            }));
        }
    }
    Ok(None)
}

/// The section of a NEWS text for `version`: from the heading that
/// names the version to the next version heading (or EOF). A heading
/// is a line that, after stripping leading `#`s and space, starts
/// with the version (optional `v` prefix), `Version <version>`, or
/// `<version>` followed by a date or bracket. A file with no version
/// headings has no attributable section.
fn extract_version_section(text: &str, version: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    // Heading judgement reads control-stripped lines, like the
    // generator renders them: an escape-wrapped heading is still
    // the heading, and escape letters are never body text. The
    // section text itself keeps the original lines.
    let cleaned: Vec<String> = lines
        .iter()
        .map(|line| strip_terminal_controls(line))
        .collect();
    let is_heading = |line: &str| -> bool {
        let stripped = line.trim_start_matches(['#', ' ', '\t']);
        is_version_heading(stripped, version)
    };
    let start = cleaned.iter().position(|line| is_heading(line))?;
    // The section heading's level: a section ends at a heading of
    // equal or higher level (fewer or equal `#`s). Deeper subheadings
    // (`### Added` under `## 2.0`) stay inside the section. An
    // underline-style heading counts as level 1.
    let section_level = cleaned[start]
        .chars()
        .take_while(|c| *c == '#')
        .count()
        .max(1);
    let mut end = lines.len();
    for (i, line) in cleaned.iter().enumerate().skip(start + 1) {
        // A new section starts at a version heading for another
        // version (at any level), or at a markdown heading of equal
        // or higher level than the section heading.
        let stripped = line.trim_start_matches(['#', ' ', '\t']);
        let hashes = line.chars().take_while(|c| *c == '#').count();
        if is_version_heading(stripped, "") {
            end = i;
            break;
        }
        if hashes > 0 && hashes <= section_level && !stripped.is_empty() {
            end = i;
            break;
        }
        // Underline-style headings (`===` / `---`) end a section
        // when the line above them is not the section heading.
        if (line.trim().chars().all(|c| c == '=') || line.trim().chars().all(|c| c == '-'))
            && !line.trim().is_empty()
            && i > start + 1
        {
            end = i - 1;
            break;
        }
    }
    let section: Vec<&str> = lines[start..end]
        .iter()
        .copied()
        .skip_while(|line| line.trim().is_empty())
        .collect();
    let section: Vec<&str> = section
        .iter()
        .rev()
        .skip_while(|line| line.trim().is_empty())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .copied()
        .collect();
    // Cap the section: the generator takes the first lines; a
    // runaway NEWS file must not flood the entry.
    let capped: Vec<&str> = section.into_iter().take(100).collect();
    // A heading with no body is no section: it must not block a
    // later candidate carrying the real text, and the generator
    // would render a highlights header with no bullets from it.
    // The body judgement is the generator's: a line it would
    // render (controls stripped, not blank, not a heading, not
    // a bare marker or underline), or a non-`#` heading line
    // carrying its summary inline.
    let has_body = capped.iter().enumerate().any(|(i, line)| {
        if i == 0 {
            return heading_carries_body(line, version);
        }
        let stripped = strip_terminal_controls(line);
        let trimmed = stripped.trim();
        !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.chars().all(|c| c == '=')
            && !trimmed
                .trim_start_matches(['-', '*', ' '])
                .trim()
                .is_empty()
    });
    if !has_body {
        return None;
    }
    Some(capped.join("\n"))
}

/// True when a section heading line carries body text past the
/// version itself (`2.0: Fix a crash`): the generator renders a
/// non-`#` heading line as a bullet, so that text is the body.
/// A `#` heading is skipped by the generator and never counts.
/// A pure heading has no remainder once the version and its
/// dressing are removed: terminal escapes (stripped first, as
/// the generator strips them), a date in any spelling
/// (`2.0 (2026-01-01)`, `Version 2.0 - January 2026`,
/// `2.0, released on the 1st of January 2026`,
/// `2.0 (release date: January 1, 2026 CET)`,
/// `2.0 (January 1, 2026 IST)`, `2.0 (2026-01-01T12:00:00Z)`),
/// a prerelease or LTS suffix (`2.0-rc1`, `2.0 LTS`), a
/// release-kind phrase (`2.0 maintenance release`,
/// `2.0 security release`, `2.0 bug fix release`), or the
/// version repeated (`2.0 (version 2.0)`).
/// Only date and version words are discounted, and the
/// release-kind words only inside that phrase, so a summary
/// riding on the heading (`2.0 (Jan 2026): Fix a crash`,
/// `2.0: January fixes`, `2.0: Security fix`) still counts
/// as body.
fn heading_carries_body(line: &str, version: &str) -> bool {
    let line = strip_terminal_controls(line);
    if line.trim_start().starts_with('#') {
        return false;
    }
    let stripped = line.trim_start_matches(['#', ' ', '\t']);
    let rest = strip_version_word(stripped).unwrap_or(stripped);
    let rest = strip_heading_version_prefix(rest);
    let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
    let rest = rest.strip_prefix(version).unwrap_or(rest);
    // The remainder's words, digits and punctuation aside: a word
    // that is only date or version dressing (`Jan`, `2026`,
    // `1st`, `rc1`, `released`) is not body; any other word is.
    // Release-kind words (`security`, `bug fix`, `maintenance`)
    // dress the heading only inside the release phrase, so the
    // scan is phrase-aware: `2.0 security release` is pure,
    // `2.0: Security fix` is a summary and counts as body.
    let cores: Vec<String> = rest
        .split(|c: char| !c.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(|token| {
            token
                .trim_matches(|c: char| c.is_ascii_digit())
                .to_lowercase()
        })
        .filter(|core| !core.is_empty())
        .collect();
    let mut index = 0;
    while index < cores.len() {
        let word = cores[index].as_str();
        if is_heading_dressing_word(word) {
            index += 1;
        } else if let Some(len) = release_kind_phrase_len(&cores[index..]) {
            index += len;
        } else {
            return true;
        }
    }
    false
}

/// The length of a release-kind phrase at the head of
/// `cores`: kind words (`maintenance`, `bugfix`, `bug fix`,
/// `security fix`, `point`, `hotfix`, `minor`, `major`,
/// `feature`, `patch`) closed by `release`. The kind words
/// alone are a summary (`2.0: Security fix`), never dressing.
fn release_kind_phrase_len(cores: &[String]) -> Option<usize> {
    let kind_len = match cores.first().map(String::as_str) {
        Some("bug" | "security") if cores.get(1).map(String::as_str) == Some("fix") => 2,
        Some(
            "maintenance" | "bugfix" | "bug" | "fix" | "point" | "security" | "hotfix" | "minor"
            | "major" | "feature" | "patch",
        ) => 1,
        _ => return None,
    };
    (cores.get(kind_len).map(String::as_str) == Some("release")).then_some(kind_len + 1)
}

/// A word that dresses a pure version heading without carrying
/// body: a month or weekday name, a date ordinal or clock mark,
/// or a version qualifier. Compared lowercased, digits already
/// trimmed (`rc1` arrives as `rc`, `1st` as `st`).
fn is_heading_dressing_word(word: &str) -> bool {
    matches!(
        word,
        // Months, full and abbreviated.
        "january" | "jan" | "february" | "feb" | "march" | "mar" | "april" | "apr"
            | "may" | "june" | "jun" | "july" | "jul" | "august" | "aug" | "september"
            | "sep" | "sept" | "october" | "oct" | "november" | "nov" | "december" | "dec"
            // Weekdays, full and abbreviated.
            | "monday" | "mon" | "tuesday" | "tue" | "tues" | "wednesday" | "wed"
            | "thursday" | "thu" | "thur" | "thurs" | "friday" | "fri" | "saturday"
            | "sat" | "sunday" | "sun"
            // Date dressing: ordinals, the function words a date
            // phrase rides on, clock marks, timezone names, and
            // the ISO 8601 `T` separator / `Z` designator a
            // timestamp token splits into (`2026-01-01T12:00:00Z`).
            | "st" | "nd" | "rd" | "th" | "of" | "on" | "at" | "the" | "date" | "am" | "pm"
            | "t" | "z"
            // Timezone abbreviations: Europe/Africa, the
            // Americas, Asia, and Oceania. Common-word
            // abbreviations (CAT, PET, ART) stay body words.
            | "utc" | "gmt" | "wet" | "west" | "bst" | "ist" | "cet" | "cest" | "eet" | "eest"
            | "msk" | "fet" | "trt" | "sast" | "gst" | "azt" | "samt"
            | "nst" | "ndt" | "ast" | "adt" | "est" | "edt" | "cst" | "cdt" | "mst" | "mdt"
            | "pst" | "pdt" | "akst" | "akdt" | "hst" | "hast" | "hadt" | "sst" | "sdt" | "chst"
            | "brt" | "clt" | "pyt" | "uyt"
            | "pkt" | "npt" | "bdt" | "mmt" | "ict" | "wib" | "wita" | "wit" | "sgt" | "hkt"
            | "jst" | "kst" | "yekt" | "omst" | "novt" | "krat" | "irkt" | "yakt" | "vlat"
            | "magt" | "pett"
            | "awst" | "acst" | "acdt" | "aest" | "aedt" | "nzst" | "nzdt" | "chast" | "chadt"
            | "fjt"
            // Version dressing. Release-kind words are not
            // here: they dress only inside the release phrase
            // (`release_kind_phrase_len`).
            | "version" | "release" | "released" | "v" | "alpha" | "beta" | "rc" | "pre"
            | "preview" | "dev" | "snapshot" | "final" | "stable" | "build" | "lts"
    )
}

/// The version text after a heading's `v` / `[` prefix, in
/// either combination a bare heading carries (`v2.0`, `[2.0]`,
/// `[v2.0]`) — and after the Version/Release word too
/// (`Version v2.0`, `Version [v2.0]`), where the prefix was
/// previously read only on the bare form.
/// The text after a heading's Version/Release word, case
/// aside, with whitespace or a colon after the word
/// (`Version 2.0`, `VERSION\t2.0`, `Version: 2.0`).
fn strip_version_word(text: &str) -> Option<&str> {
    for word in ["version", "release"] {
        let Some(head) = text.get(..word.len()) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(word) {
            continue;
        }
        let rest = &text[word.len()..];
        if rest.starts_with([' ', '\t', ':']) {
            return Some(
                rest.trim_start_matches([' ', '\t'])
                    .strip_prefix(':')
                    .unwrap_or(rest.trim_start_matches([' ', '\t']))
                    .trim_start_matches([' ', '\t']),
            );
        }
    }
    None
}

fn strip_heading_version_prefix(text: &str) -> &str {
    let text = text.strip_prefix('[').unwrap_or(text);
    text.strip_prefix(['v', 'V']).unwrap_or(text)
}

/// True when `stripped` (a line with leading `#`s and whitespace removed)
/// is a heading for `version`. With an empty `version`, any
/// version-like heading matches.
fn is_version_heading(stripped: &str, version: &str) -> bool {
    if stripped.is_empty() {
        return false;
    }
    let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
    // `Version 2.0`, `version 2.0`, `Release 2.0`, each with the
    // same dressing a bare heading carries (`Version 2.0: ...`,
    // `Version 2.0, January 2026`) and the same `v` / `[` prefix
    // (`Version v2.0`, `Version [2.0]`).
    if let Some(rest) = strip_version_word(stripped) {
        let rest = strip_heading_version_prefix(rest);
        if version.is_empty() {
            return rest.chars().next().is_some_and(|c| c.is_ascii_digit());
        }
        return version_with_dressing(rest, version);
    }
    // `2.0`, `v2.0`, `2.0 (2026-01-01)`, `[2.0]`, `[v2.0]`.
    let candidate = strip_heading_version_prefix(stripped);
    if version.is_empty() {
        // Any dotted version, not just any line starting with a
        // digit (`2026-01-01: ...` is a date, not a heading).
        let mut chars = candidate.chars();
        if !chars.next().is_some_and(|c| c.is_ascii_digit()) {
            return false;
        }
        let mut seen_dot = false;
        let mut seen_digit_after_dot = false;
        for c in chars {
            if c == '.' {
                seen_dot = true;
            } else if c.is_ascii_digit() {
                if seen_dot {
                    seen_digit_after_dot = true;
                }
            } else {
                break;
            }
        }
        return seen_dot && seen_digit_after_dot;
    }
    version_with_dressing(candidate, version)
}

/// `text` is `version` alone or `version` followed by heading
/// dressing: a space, bracket, colon, dash, or comma (`2.0`,
/// `2.0 (2026-01-01)`, `[2.0]`, `2.0: Fix`, `2.0-rc1`,
/// `2.0, January 2026`). A digit or dot straight after the
/// version is a longer version (`2.01`, `2.0.1`), never this one.
fn version_with_dressing(text: &str, version: &str) -> bool {
    match text.strip_prefix(version) {
        Some("") => true,
        Some(rest) => rest.starts_with([' ', '\t', '(', ']', ':', '-', ',']),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_empty(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), []).expect("write fixture file");
    }

    #[test]
    fn find_tarball_finds_the_previously_missed_suffixes() {
        // `.txz` / `.tbz2` / `.tar.lz` / `.tar.lzma` were archives
        // to the changelog generator and tarballs to the gate but
        // invisible to the NEWS lookup, so their NEWS was lost.
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-tarball");
        write_empty(&dir.0, "foo-2.0.txz");
        write_empty(&dir.0, "foo-2.0.tbz2");
        write_empty(&dir.0, "foo-2.0.tar.lz");
        write_empty(&dir.0, "foo-2.0.tar.lzma");
        for name in [
            "foo-2.0.txz",
            "foo-2.0.tbz2",
            "foo-2.0.tar.lz",
            "foo-2.0.tar.lzma",
        ] {
            let found = find_tarball(&dir.0, "2.0", Some(name))
                .expect("lookup runs")
                .expect("tarball found");
            assert_eq!(found.file_name().unwrap(), name);
        }
    }

    #[test]
    fn find_tarball_ignores_a_zip_it_cannot_read() {
        // A `.zip` is an archive, not a tarball: `tar` cannot read
        // it, so the lookup must not return it as the tarball.
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-zip");
        write_empty(&dir.0, "foo-2.0.zip");
        assert!(
            find_tarball(&dir.0, "2.0", None)
                .expect("lookup runs")
                .is_none()
        );
        assert!(
            find_tarball(&dir.0, "2.0", Some("foo-2.0.zip"))
                .expect("lookup runs")
                .is_none()
        );
    }

    #[test]
    fn version_section_is_extracted_up_to_the_next_heading() {
        let news = [
            "## 1.0",
            "",
            "- Old news",
            "",
            "## 2.0",
            "",
            "- Fix a crash",
            "- Add a feature",
            "",
            "## 3.0",
            "",
            "- Future news",
            "",
        ]
        .join("\n");
        let section = extract_version_section(&news, "2.0").expect("section found");
        assert!(section.contains("Fix a crash"));
        assert!(section.contains("Add a feature"));
        assert!(!section.contains("Old news"));
        assert!(!section.contains("Future news"));
    }

    #[test]
    fn pure_heading_with_date_version_suffix_or_escapes_has_no_body() {
        // A heading alone is no section, whatever pure-heading
        // dressing it carries: a month-name date, a prerelease
        // version suffix, a repeated version, or terminal escapes
        // around the date. The alphabetic remainder test read the
        // month, the suffix, and the escape letters as body text,
        // so the empty section blocked a later candidate.
        for heading in [
            "2.0 (2026-01-01)",
            "2.0 (Jan 1, 2026)",
            "Version 2.0 - January 2026",
            "2.0, released 1st January 2026",
            "2.0 released on January 1, 2026",
            "2.0 (release date: January 1, 2026)",
            "2.0 LTS",
            "2.0 (January 1, 2026 CET)",
            "2.0 (January 1, 2026 PST)",
            "2.0 (2026-01-01T12:00:00Z)",
            "2.0, released on the 1st of January 2026 at 12:00 CET",
            // Timezone abbreviations beyond the first list, and
            // release-kind dressing: a maintenance / bugfix /
            // point / security release heading is still pure.
            "2.0 (January 1, 2026 IST)",
            "2.0 (January 1, 2026 JST)",
            "2.0 (January 1, 2026 WEST)",
            "2.0 (January 1, 2026 AEST)",
            "2.0 (January 1, 2026 ACST)",
            "2.0 (January 1, 2026 AWST)",
            "2.0 (January 1, 2026 NZST)",
            "2.0 (January 1, 2026 KST)",
            "2.0 (January 1, 2026 SAST)",
            "2.0 (January 1, 2026 WET)",
            "2.0 maintenance release",
            "2.0 bugfix release",
            "2.0 bug-fix release",
            "2.0 point release",
            "2.0 security release",
            "2.0 bug fix release",
            "2.0 security fix release",
            "2.0 hotfix release",
            "2.0 minor release",
            "2.0 feature release",
            "2.0 patch release",
            "2.0 (maintenance release, January 1, 2026 IST)",
            "2.0-rc1",
            "2.0 (version 2.0)",
            "2.0 \u{1b}[31m(2026-01-01)\u{1b}[0m",
            "\u{1b}[31m2.0\u{1b}[0m (Jan 1, 2026)",
        ] {
            assert!(
                extract_version_section(&format!("{heading}\n"), "2.0").is_none(),
                "heading {heading:?} alone is no section"
            );
            // The same heading above real body is a section.
            let section = extract_version_section(&format!("{heading}\n\n- Fix a crash\n"), "2.0")
                .unwrap_or_else(|| panic!("heading {heading:?} with body is a section"));
            assert!(section.contains("Fix a crash"), "section: {section}");
        }
        // A heading carrying its summary inline is body, date or
        // not: only the date/version words are discounted.
        for heading in [
            "2.0: Fix a crash",
            "2.0 (Jan 2026): Fix a crash",
            "2.0: January fixes",
            "2.0 security release: Fix a crash",
            "2.0 maintenance release: Fix a crash",
            "2.0: Security fix for a crash",
            // Release-kind words are dressing only inside the
            // release phrase: a summary that is just the fix
            // itself still counts as body.
            "2.0: Security fix",
            "2.0: Bug fix",
            "2.0 security fix",
            "2.0 bug fix",
            "2.0: Fix",
            "2.0: Security",
            "2.0 maintenance",
            "2.0 patch",
            "2.0 (Jan 2026 IST): Fix a crash",
        ] {
            assert!(
                extract_version_section(&format!("{heading}\n"), "2.0").is_some(),
                "heading {heading:?} carries its body"
            );
        }
    }

    #[test]
    fn tar_failure_detail_is_one_flattened_line() {
        // `tar` stderr is attacker-influenced (member names ride
        // in it) and multi-line: the error detail must flatten to
        // one line with terminal controls stripped, like every
        // other untrusted string in an error slot.
        if crate::env::command("tar")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-tar-stderr");
        std::fs::write(dir.0.join("foo-2.0.tar.gz"), b"not a tarball at all").unwrap();
        let err = tar_list(
            &dir.0.join("foo-2.0.tar.gz"),
            std::time::Instant::now() + TAR_TIMEOUT,
        )
        .expect_err("a garbage archive fails to list");
        let NewsError::Unreadable(detail) = err else {
            panic!("expected Unreadable, got {err:?}");
        };
        assert!(
            !detail.contains('\n') && !detail.contains('\u{1b}'),
            "detail is one flattened line: {detail:?}"
        );
        assert_eq!(
            tar_stderr_detail(b"tar: bad\n\x1b[31msecond line\x1b[0m\n"),
            "tar: bad \u{2026}second line\u{2026}"
        );
    }

    #[test]
    fn version_heading_forms_match() {
        assert!(is_version_heading("2.0 (2026-01-01)", "2.0"));
        assert!(is_version_heading("v2.0", "2.0"));
        assert!(is_version_heading("Version 2.0", "2.0"));
        assert!(is_version_heading("[2.0]", "2.0"));
        assert!(!is_version_heading("2.1", "2.0"));
        assert!(!is_version_heading("Fix a crash", "2.0"));
        assert!(is_version_heading("3.0", ""));
        // The `v` / `[` prefix a bare heading carries rides after
        // the Version/Release word too.
        for heading in [
            "Version v2.0",
            "Version [2.0]",
            "Version [v2.0]",
            "Release v2.0",
            "version [v2.0]",
            "[v2.0]",
            "VERSION v2.0",
            "Version: [2.0]",
        ] {
            assert!(is_version_heading(heading, "2.0"), "heading {heading:?}");
        }
        assert!(is_version_heading("Version v3.0", ""));
        assert!(is_version_heading("Version [3.0]", ""));
        assert!(!is_version_heading("Version v2.1", "2.0"));
        assert!(!heading_carries_body("Version [v2.0]", "2.0"));
        assert!(heading_carries_body("Version v2.0: Fix a crash", "2.0"));
        let section = extract_version_section(
            "Version v2.0\n\n- Fix a crash\n\nVersion v3.0\n\n- Future news\n",
            "2.0",
        )
        .expect("Version v heading is a section");
        assert!(section.contains("Fix a crash"), "section: {section}");
        assert!(!section.contains("Future news"), "section: {section}");
        // A tab is heading whitespace wherever a space is: after
        // the hashes, after the Version word, and after the
        // version itself.
        for news in [
            "\t2.0\n\n- Fix a crash\n",
            "##\t2.0\n\n- Fix a crash\n",
            "Version\t2.0\n\n- Fix a crash\n",
            "2.0\t(2026-01-01)\n\n- Fix a crash\n",
            "## 2.0\n\n- Fix a crash\n\n##\t3.0\n\n- Future news\n",
        ] {
            let section = extract_version_section(news, "2.0")
                .unwrap_or_else(|| panic!("tab heading in {news:?} is a section"));
            assert!(section.contains("Fix a crash"), "section: {section}");
            assert!(!section.contains("Future news"), "section: {section}");
        }
    }

    #[test]
    fn version_section_keeps_deeper_subheadings() {
        // Keep-a-Changelog shape: `### Added` / `### Fixed` under
        // `## 2.0` stay inside the section; only the next `##`
        // version heading (or a heading of equal or higher level)
        // ends it.
        let news = [
            "## 1.0",
            "",
            "- Old news",
            "",
            "## 2.0",
            "",
            "### Added",
            "",
            "- Add a new subcommand",
            "",
            "### Fixed",
            "",
            "- Fix a crash in the parser",
            "",
            "## 1.0",
            "",
            "- Old news again",
            "",
        ]
        .join("\n");
        let section = extract_version_section(&news, "2.0").expect("section found");
        assert!(section.contains("Add a new subcommand"));
        assert!(section.contains("Fix a crash in the parser"));
        assert!(!section.contains("Old news"));
    }

    #[test]
    fn no_version_headings_means_no_section() {
        let news = "- Fix a crash\n- Add a feature\n";
        assert!(extract_version_section(news, "2.0").is_none());
    }

    #[test]
    fn news_candidates_prefer_news_over_changelog_and_shallow_over_deep() {
        let members = vec![
            "foo-2.0/doc/NEWS".to_string(),
            "foo-2.0/ChangeLog".to_string(),
            "foo-2.0/NEWS".to_string(),
        ];
        let candidates = news_candidates(&members);
        assert_eq!(candidates[0], "foo-2.0/NEWS");
    }

    #[test]
    fn tar_round_trip_extracts_a_section() {
        // Build a real tarball with the `tar` command when it is
        // available; skip the test where it is not.
        if crate::env::command("tar")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = crate::env::temp_dir()
            .join(format!("geectl-changelog-news-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("foo-2.0")).unwrap();
        std::fs::write(
            dir.join("foo-2.0/NEWS"),
            "## 1.0\n\n- Old\n\n## 2.0\n\n- Fix a crash\n",
        )
        .unwrap();
        let tarball = dir.join("foo-2.0.tar.gz");
        let status = crate::env::command("tar")
            .args(["-czf"])
            .arg(&tarball)
            .args(["-C"])
            .arg(&dir)
            .arg("foo-2.0")
            .status()
            .unwrap();
        assert!(status.success());
        let section = extract_news_section(&tarball, "2.0")
            .expect("extraction runs")
            .expect("section found");
        assert_eq!(section.source_file, "foo-2.0/NEWS");
        assert!(section.text.contains("Fix a crash"));
        assert!(!section.text.contains("Old"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_tarball_prefers_source0_then_version_then_sole() {
        // A distinct temp dir from the tar round-trip test: the two
        // run in parallel threads of one process.
        let dir = crate::env::temp_dir().join(format!(
            "geectl-changelog-news-find-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["foo-1.0.tar.gz", "foo-2.0.tar.gz", "other.tar.gz"] {
            std::fs::write(dir.join(name), b"").unwrap();
        }
        let base = |p: Result<Option<PathBuf>, NewsError>| {
            p.expect("lookup runs")
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        };
        // Source0 names one outright.
        assert_eq!(
            base(find_tarball(&dir, "2.0", Some("other.tar.gz"))),
            Some("other.tar.gz".to_string())
        );
        // Otherwise the tarball carrying the version wins.
        assert_eq!(
            base(find_tarball(&dir, "2.0", None)),
            Some("foo-2.0.tar.gz".to_string())
        );
        // With no version match and several tarballs, no pick.
        assert_eq!(find_tarball(&dir, "9.9", None), Ok(None));
        // A sole tarball is the pick whatever its name.
        std::fs::remove_file(dir.join("foo-1.0.tar.gz")).unwrap();
        std::fs::remove_file(dir.join("foo-2.0.tar.gz")).unwrap();
        assert_eq!(
            base(find_tarball(&dir, "9.9", None)),
            Some("other.tar.gz".to_string())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tar_archive_arg_prefixes_dash_leading_paths() {
        assert_eq!(
            tar_archive_arg(std::path::Path::new("-foo-2.0.tar.gz")),
            "./-foo-2.0.tar.gz"
        );
        assert_eq!(
            tar_archive_arg(std::path::Path::new("foo-2.0.tar.gz")),
            "foo-2.0.tar.gz"
        );
        assert_eq!(
            tar_archive_arg(std::path::Path::new("/tmp/foo-2.0.tar.gz")),
            "/tmp/foo-2.0.tar.gz"
        );
    }

    #[test]
    fn tar_extracts_a_dash_leading_member_name() {
        // A member whose name starts with `-` is an operand, never
        // an option: without the `--` separator `tar` parses it as a
        // flag.
        if crate::env::command("tar")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = crate::env::temp_dir().join(format!(
            "geectl-changelog-news-dash-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("--weird"), "## 2.0\n\n- Fix a crash\n").unwrap();
        let tarball = dir.join("foo-2.0.tar.gz");
        let status = crate::env::command("tar")
            .args(["-czf"])
            .arg(&tarball)
            .args(["-C"])
            .arg(&dir)
            .args(["--", "--weird"])
            .status()
            .unwrap();
        assert!(status.success());
        let members =
            tar_list(&tarball, std::time::Instant::now() + TAR_TIMEOUT).expect("listing runs");
        assert!(members.iter().any(|m| m == "--weird"));
        let text = tar_extract(&tarball, "--weird", std::time::Instant::now() + TAR_TIMEOUT)
            .expect("extraction runs");
        assert!(text.contains("Fix a crash"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tar_extract_refuses_an_oversized_member() {
        if crate::env::command("tar")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = crate::env::temp_dir().join(format!(
            "geectl-changelog-news-cap-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("foo-2.0")).unwrap();
        let big = "- filler\n".repeat(200_000);
        std::fs::write(dir.join("foo-2.0/NEWS"), format!("## 2.0\n\n{big}")).unwrap();
        let tarball = dir.join("foo-2.0.tar.gz");
        let status = crate::env::command("tar")
            .args(["-czf"])
            .arg(&tarball)
            .args(["-C"])
            .arg(&dir)
            .arg("foo-2.0")
            .status()
            .unwrap();
        assert!(status.success());
        let err = extract_news_section(&tarball, "2.0").expect_err("oversized member is refused");
        assert_eq!(err, NewsError::OutputTooLarge);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_tarball_exact_version_and_ambiguity_refusal() {
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-exact");
        write_empty(&dir.0, "foo-11.0.tar.gz");
        write_empty(&dir.0, "bar-1.0.1.tar.gz");
        // 1.0 is a substring of both names, the version of neither.
        assert_eq!(find_tarball(&dir.0, "1.0", None), Ok(None));
        write_empty(&dir.0, "foo-1.0.tar.gz");
        // One exact match wins over the substring names.
        assert_eq!(
            find_tarball(&dir.0, "1.0", None)
                .expect("lookup runs")
                .expect("exact tarball")
                .file_name()
                .unwrap(),
            "foo-1.0.tar.gz"
        );
        write_empty(&dir.0, "bar-1.0.tar.xz");
        // Two exact matches: directory order must not pick one.
        let err = find_tarball(&dir.0, "1.0", None).expect_err("ambiguous tarballs refused");
        assert!(matches!(err, NewsError::Ambiguous(_)), "{err}");
        assert!(err.to_string().contains("foo-1.0.tar.gz"), "{err}");
        // An unreadable directory is an error, never "no tarball".
        let err = find_tarball(&dir.0.join("missing"), "1.0", None)
            .expect_err("missing directory errors");
        assert!(matches!(err, NewsError::Unreadable(_)), "{err}");
    }

    #[test]
    fn extract_tries_later_candidates() {
        if crate::env::command("tar")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-candidates");
        std::fs::create_dir_all(dir.0.join("foo-2.0")).unwrap();
        std::fs::write(dir.0.join("foo-2.0/NEWS"), "## 1.0\n\n- Old\n").unwrap();
        std::fs::write(dir.0.join("foo-2.0/ChangeLog"), "## 2.0\n\n- Fix a crash\n").unwrap();
        let tarball = dir.0.join("foo-2.0.tar.gz");
        let status = crate::env::command("tar")
            .args(["-czf"])
            .arg(&tarball)
            .args(["-C"])
            .arg(&dir.0)
            .arg("foo-2.0")
            .status()
            .unwrap();
        assert!(status.success());
        let section = extract_news_section(&tarball, "2.0")
            .expect("extraction runs")
            .expect("section found in a later candidate");
        assert_eq!(section.source_file, "foo-2.0/ChangeLog");
        assert!(section.text.contains("Fix a crash"));
    }

    #[test]
    fn find_tarball_extended_version_is_not_exact() {
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-extended");
        write_empty(&dir.0, "foo-1.0-rc1.tar.gz");
        write_empty(&dir.0, "foo-1.0.x.tar.gz");
        write_empty(&dir.0, "foo-1.0-src.tar.gz");
        write_empty(&dir.0, "bar-2.0.tar.gz");
        // An extended version is a different version, never exact 1.0.
        assert_eq!(find_tarball(&dir.0, "1.0", None), Ok(None));
        write_empty(&dir.0, "foo-1.0.tar.gz");
        // The exact tarball wins; the extended names do not make it
        // ambiguous.
        assert_eq!(
            find_tarball(&dir.0, "1.0", None)
                .expect("lookup runs")
                .expect("exact tarball")
                .file_name()
                .unwrap(),
            "foo-1.0.tar.gz"
        );
    }

    #[test]
    fn name_carries_version_non_ascii_version_does_not_panic() {
        assert!(!name_carries_version("foo-\u{e9}1.0x.tar.gz", "\u{e9}1.0"));
        assert!(name_carries_version("foo-\u{e9}1.0.tar.gz", "\u{e9}1.0"));
        assert!(name_carries_version(
            "x\u{e9}1.0-foo-\u{e9}1.0.tar.gz",
            "\u{e9}1.0"
        ));
    }

    #[test]
    fn heading_only_section_is_no_section() {
        assert_eq!(
            extract_version_section("## 2.0\n\n## 1.0\n\n- Old\n", "2.0"),
            None
        );
        // A subheading alone is not a body either.
        assert_eq!(
            extract_version_section("## 2.0\n\n### Added\n\n## 1.0\n\n- Old\n", "2.0"),
            None
        );
        // Underline-style heading with no body.
        assert_eq!(
            extract_version_section("2.0\n===\n\n1.0\n===\n\n- Old\n", "2.0"),
            None
        );
        // Control-only lines are not a body.
        assert_eq!(
            extract_version_section("## 2.0\n\n\u{202e}\u{200b}\n\n## 1.0\n\n- Old\n", "2.0"),
            None
        );
        // A heading carrying its summary inline is a body.
        let section = extract_version_section("2.0: Fix a crash\n\n1.0\n\n- Old\n", "2.0")
            .expect("inline summary section");
        assert!(section.contains("Fix a crash"), "{section}");
    }

    #[test]
    fn extract_skips_heading_only_candidate() {
        if crate::env::command("tar")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-heading-only");
        std::fs::create_dir_all(dir.0.join("foo-2.0")).unwrap();
        std::fs::write(dir.0.join("foo-2.0/NEWS"), "## 2.0\n\n## 1.0\n\n- Old\n").unwrap();
        std::fs::write(dir.0.join("foo-2.0/ChangeLog"), "## 2.0\n\n- Fix a crash\n").unwrap();
        let tarball = dir.0.join("foo-2.0.tar.gz");
        let status = crate::env::command("tar")
            .args(["-czf"])
            .arg(&tarball)
            .args(["-C"])
            .arg(&dir.0)
            .arg("foo-2.0")
            .status()
            .unwrap();
        assert!(status.success());
        let section = extract_news_section(&tarball, "2.0")
            .expect("extraction runs")
            .expect("section found in a later candidate");
        assert_eq!(section.source_file, "foo-2.0/ChangeLog");
        assert!(section.text.contains("Fix a crash"));
    }

    #[test]
    fn extract_candidate_budget_exhaustion_is_an_error_not_no_news() {
        // Hundreds of vendored CHANGELOG files must not each start
        // another full archive scan: the candidate budget bounds
        // the work, and exhausting it without a section is an
        // explicit error, never "no NEWS".
        if crate::env::command("tar")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-budget");
        for i in 0..40 {
            let vendored = dir.0.join(format!("foo-2.0/vendor{i}"));
            std::fs::create_dir_all(&vendored).unwrap();
            std::fs::write(vendored.join("CHANGELOG"), "## 1.0\n\n- Old\n").unwrap();
        }
        let tarball = dir.0.join("foo-2.0.tar.gz");
        let status = crate::env::command("tar")
            .args(["-czf"])
            .arg(&tarball)
            .args(["-C"])
            .arg(&dir.0)
            .arg("foo-2.0")
            .status()
            .unwrap();
        assert!(status.success());
        let err = extract_news_section(&tarball, "2.0")
            .expect_err("budget exhaustion must not read as no NEWS");
        assert!(
            err.to_string().contains("budget"),
            "error names the budget: {err}"
        );
        // A section inside the budget is still found however many
        // candidates follow it: the preferred NEWS wins first.
        std::fs::write(dir.0.join("foo-2.0/NEWS"), "## 2.0\n\n- Fix a crash\n").unwrap();
        let status = crate::env::command("tar")
            .args(["-czf"])
            .arg(&tarball)
            .args(["-C"])
            .arg(&dir.0)
            .arg("foo-2.0")
            .status()
            .unwrap();
        assert!(status.success());
        let section = extract_news_section(&tarball, "2.0")
            .expect("extraction runs")
            .expect("section found inside the budget");
        assert_eq!(section.source_file, "foo-2.0/NEWS");
    }

    #[test]
    fn extract_budget_boundaries_and_shared_deadline() {
        if crate::env::command("tar")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = crate::obs::test_support::TestTempDir::new("geectl-news-budget-bounds");
        for i in 0..3 {
            let vendored = dir.0.join(format!("foo-2.0/vendor{i}"));
            std::fs::create_dir_all(&vendored).unwrap();
            std::fs::write(vendored.join("CHANGELOG"), "## 1.0\n\n- Old\n").unwrap();
        }
        let tarball = dir.0.join("foo-2.0.tar.gz");
        let status = crate::env::command("tar")
            .args(["-czf"])
            .arg(&tarball)
            .args(["-C"])
            .arg(&dir.0)
            .arg("foo-2.0")
            .status()
            .unwrap();
        assert!(status.success());
        let deadline = std::time::Instant::now() + TAR_TIMEOUT;
        // Exactly at the cap every candidate was examined, so no
        // section really is no NEWS.
        assert_eq!(
            extract_news_section_budgeted(&tarball, "2.0", deadline, 3),
            Ok(None)
        );
        // One candidate past the cap: budget exhaustion, not None.
        let err = extract_news_section_budgeted(&tarball, "2.0", deadline, 2)
            .expect_err("one candidate past the cap is refused");
        assert!(matches!(err, NewsError::BudgetExhausted(_)), "{err}");
        // A deadline already spent is a timeout before any scan,
        // never a fresh per-candidate timeout or a silent None.
        let err = extract_news_section_budgeted(
            &tarball,
            "2.0",
            std::time::Instant::now() - Duration::from_secs(1),
            MAX_NEWS_CANDIDATES,
        )
        .expect_err("a spent deadline is refused");
        assert_eq!(err, NewsError::Timeout);
    }

    #[test]
    fn drain_capped_pipe_error_is_not_complete() {
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if buf.is_empty() {
                    return Ok(0);
                }
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "boom"))
            }
        }
        let err =
            drain_capped(Some(FailingReader)).expect_err("a pipe error must not read as complete");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }
}
