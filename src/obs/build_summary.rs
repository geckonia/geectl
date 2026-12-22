//! Build-log summary: the verdict over a fetched build log.
//!
//! Port of the verdict logic in the packaging skill's
//! `scripts/build-summary.sh`, for a server-side log: the build
//! verdict line, the rpmlint badness abort, the RPMLINT section, and
//! the post-build check findings. The user()/group() check the script
//! runs against the built RPMs has no input here — a fetched log
//! carries no RPMs — so it reads as unchecked, with the reason, and
//! the install failure it predicts surfaces as the post-build
//! "failed to install rpms, aborting build" finding instead.
//!
//! One deliberate difference from the script: it greps the raw log
//! for `^RPM build errors`, which misses the line on real server
//! logs (it carries the `[  38s] ` prefix); the port strips
//! timestamps first, then matches, so it catches both forms.
//!
//! The verdict is data, not a tool error: a failed build still
//! returns its summary (a build outcome is data in the build family,
//! like `results`), and the caller gates on `summary.verdict`.
//! Findings that need judgement on whether they are red — rpmlint
//! `E:`/`W:` lines below the badness threshold — are reported as
//! findings, never as a red: only the decidable signals flip the
//! verdict (a `failed "build ..."` line, a badness abort, a
//! post-build check finding on a green build).
//!
//! Log lines are third-party text (`%check` output and rpmlint
//! messages quote whatever upstream's tests print). The parser works
//! on the raw lines so sanitization can never flip a verdict; the
//! payload keeps them raw, and the text rendering sanitizes them
//! with a marker per removed run, so a control character in a
//! quoted line cannot move the reader's terminal.

use serde::Serialize;

use super::build::strip_timestamp_prefix;

/// The verdict over a build log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuildLogVerdict {
    /// The log carries a `finished "build ..."` line and no red signal.
    Green,
    /// The log carries a `failed "build ..."` line, a badness abort,
    /// or a post-build check finding on a green build.
    Failed,
    /// The log exists but the build never reached a conclusion
    /// (still running, or killed).
    NoVerdict,
    /// There is no log to summarize.
    NoLog,
}

/// The summary of a fetched build log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildLogSummary {
    /// The verdict over the log.
    pub verdict: BuildLogVerdict,
    /// The last `finished "build ..."` / `failed "build ..."` line,
    /// timestamps stripped.
    pub verdict_line: Option<String>,
    /// The rpmlint badness-abort line, when the log carries one.
    pub badness_abort: Option<String>,
    /// The `RPM build errors` line, when the log carries one.
    /// Listed, never red on its own: the `failed "build ..."`
    /// line is the verdict for it.
    pub rpm_errors: Option<String>,
    /// The rpmlint summary line (`N packages ... checked; ...`),
    /// when the log carries one.
    pub rpmlint_summary: Option<String>,
    /// Deduped, sorted `E:` lines from the log. Findings, never
    /// red on their own: only the badness abort flips the verdict.
    pub rpmlint_errors: Vec<String>,
    /// Deduped, sorted `W:` lines from the log.
    pub rpmlint_warnings: Vec<String>,
    /// Post-build check findings, in log order: unowned directories,
    /// a forbidden Requires, a chkstat error, a failed install
    /// script, a modified filelist, a failed RPM install, an
    /// unversioned self-provide.
    pub post_build: Vec<String>,
    /// The user()/group() check: never runnable from a log alone.
    pub user_group: UserGroupCheck,
    /// Notes that are never red: why there is no verdict, a
    /// truncated log window.
    pub notes: Vec<String>,
}

/// The user()/group() check: whether a built RPM requires a
/// user()/group() its own scriptlets create and nothing provides.
/// From a fetched log alone there are no RPMs to query, so the
/// check never runs and the reason says so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserGroupCheck {
    /// True only when the built RPMs were queried.
    pub checked: bool,
    /// Why the check did not run, when it did not.
    pub reason: Option<String>,
}

impl UserGroupCheck {
    fn not_checked() -> Self {
        Self {
            checked: false,
            reason: Some("no built RPMs to query".to_string()),
        }
    }
}

/// Summarize a fetched build log: `None` is no log at all.
/// `truncated` says the text is only the log's last 4 MiB: the
/// verdict line and the post-build checks live at the end of the
/// log, so the verdict still holds, but earlier rpmlint lines may
/// be missing — that reads as a note, never as a red.
pub fn summarize_build_log(log: Option<&str>, truncated: bool) -> BuildLogSummary {
    let Some(log) = log else {
        return BuildLogSummary {
            verdict: BuildLogVerdict::NoLog,
            verdict_line: None,
            badness_abort: None,
            rpm_errors: None,
            rpmlint_summary: None,
            rpmlint_errors: Vec::new(),
            rpmlint_warnings: Vec::new(),
            post_build: Vec::new(),
            user_group: UserGroupCheck::not_checked(),
            notes: vec!["no log".to_string()],
        };
    };
    // The script strips the `[elapsed] ` prefix and carriage
    // returns before matching and displaying; the verdict
    // derivation works on the stripped lines so the strip can
    // never flip it.
    let lines: Vec<String> = log
        .lines()
        .map(|line| {
            let no_cr = line.replace('\r', "");
            strip_timestamp_prefix(&no_cr).to_string()
        })
        .collect();
    let verdict_line = lines
        .iter()
        .rev()
        .find(|line| line.contains("finished \"build") || line.contains("failed \"build"))
        .cloned();
    let badness_abort = lines
        .iter()
        .rev()
        .find(|line| line.contains("exceeds threshold, aborting"))
        .cloned();
    let rpm_errors = lines
        .iter()
        .rev()
        .find(|line| line.starts_with("RPM build errors"))
        .cloned();
    let rpmlint_summary = lines
        .iter()
        .rev()
        .find(|line| is_rpmlint_summary(line))
        .cloned();
    let mut rpmlint_errors = Vec::new();
    let mut rpmlint_warnings = Vec::new();
    for line in &lines {
        if line.contains(": E: ") {
            rpmlint_errors.push(line.clone());
        } else if line.contains(": W: ") {
            rpmlint_warnings.push(line.clone());
        }
    }
    rpmlint_errors.sort();
    rpmlint_errors.dedup();
    rpmlint_warnings.sort();
    rpmlint_warnings.dedup();
    let post_build = post_build_findings(&lines);
    let mut verdict = match &verdict_line {
        Some(line) if line.contains("finished \"build") => BuildLogVerdict::Green,
        Some(_) => BuildLogVerdict::Failed,
        None => BuildLogVerdict::NoVerdict,
    };
    // The script flips on a badness abort unconditionally — even
    // a log with no verdict line — while a post-build finding
    // flips only a green build.
    if badness_abort.is_some() {
        verdict = BuildLogVerdict::Failed;
    }
    if !post_build.is_empty() && verdict == BuildLogVerdict::Green {
        verdict = BuildLogVerdict::Failed;
    }
    let mut notes = Vec::new();
    if verdict == BuildLogVerdict::NoVerdict {
        notes.push("build never concluded (still running, or killed)".to_string());
    }
    if truncated {
        notes.push(
            "log truncated to the last 4 MiB; earlier rpmlint lines may be missing".to_string(),
        );
    }
    BuildLogSummary {
        verdict,
        verdict_line,
        badness_abort,
        rpm_errors,
        rpmlint_summary,
        rpmlint_errors,
        rpmlint_warnings,
        post_build,
        user_group: UserGroupCheck::not_checked(),
        notes,
    }
}

/// True when the line is an rpmlint summary line: `N packages and M
/// specfiles checked; ...` or `X error(s), Y warning(s) ...
/// badness ...`.
fn is_rpmlint_summary(line: &str) -> bool {
    // `packages and [0-9].* checked;`
    if let Some(pos) = line.find("packages and ") {
        let after = &line[pos + "packages and ".len()..];
        if after.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
            && line[pos..].contains(" checked;")
        {
            return true;
        }
    }
    // `[0-9]+ errors?, [0-9]+ warnings?.*badness`
    has_badness_summary(line)
}

/// True when the line carries `<n> error(s), <m> warning(s)`
/// followed by `badness`, matching the script's grammar
/// (`[0-9]+ errors?, [0-9]+ warnings?.*badness`): the separator
/// between the two groups is exactly `", "`, and `badness` may
/// sit anywhere after the warning count.
fn has_badness_summary(line: &str) -> bool {
    // Tokens with their byte ranges: the separator between two
    // adjacent tokens is what carries the comma, and splitting
    // the line alone would throw it away.
    let mut tokens: Vec<(usize, usize, &str)> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in line.char_indices() {
        if c.is_ascii_alphanumeric() {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            tokens.push((s, i, &line[s..i]));
        }
    }
    if let Some(s) = start.take() {
        tokens.push((s, line.len(), &line[s..]));
    }
    let mut i = 0;
    while i + 3 < tokens.len() {
        if tokens[i].2.bytes().all(|b| b.is_ascii_digit())
            && (tokens[i + 1].2 == "error" || tokens[i + 1].2 == "errors")
            && tokens[i + 2].2.bytes().all(|b| b.is_ascii_digit())
            && (tokens[i + 3].2 == "warning" || tokens[i + 3].2 == "warnings")
            && line[tokens[i + 3].1..].contains("badness")
            && &line[tokens[i + 1].1..tokens[i + 2].0] == ", "
        {
            return true;
        }
        i += 1;
    }
    false
}

/// True when the line matches the awk's `install script of .*
/// failed$`: the ` failed` tail must start at or after the end
/// of `install script of `, so a scriptlet literally named
/// `failed` does not match.
fn install_script_failed(line: &str) -> bool {
    line.ends_with(" failed")
        && line
            .find("install script of ")
            .is_some_and(|p| line.len() >= p + "install script of ".len() + " failed".len())
}

/// Post-build check findings from the stripped log lines, in log
/// order: the awk in the script, ported line by line. `prev` is the
/// last line that matched no finding pattern — the unversioned
/// self-provide finding names it.
fn post_build_findings(lines: &[String]) -> Vec<String> {
    let mut findings = Vec::new();
    let mut cur: Option<String> = None;
    let mut sep = " ".to_string();
    let mut prev = String::new();
    for line in lines {
        if line.ends_with(" is not allowed as Requires.")
            || line.starts_with("ERROR: chkstat --level secure modified package")
            || install_script_failed(line)
            || line.ends_with("modifies filelist!")
            || line == "failed to install rpms, aborting build"
        {
            if let Some(cur) = cur.take() {
                findings.push(cur);
            }
            findings.push(line.clone());
        } else if line.contains("has an unversioned self-provide") {
            if let Some(cur) = cur.take() {
                findings.push(cur);
            }
            // The awk prints `prev " has an unversioned
            // self-provide"`, so an empty prev keeps the leading
            // space.
            findings.push(format!("{prev} has an unversioned self-provide"));
        } else if line.ends_with("directories not owned by a package:") {
            if let Some(cur) = cur.take() {
                findings.push(cur);
            }
            cur = Some(line.clone());
            sep = " ".to_string();
        } else if cur.is_some() {
            // A ` - <dir>` continuation joins onto the unowned-
            // directories finding; any other line flushes it. The
            // awk requires leading spaces (`^ +- `): a bare `- `
            // or a tab-indented line is not a continuation.
            let continuation = line
                .strip_prefix(' ')
                .and_then(|rest| rest.trim_start_matches(' ').strip_prefix("- "));
            match continuation {
                Some(rest) => {
                    let cur = cur.as_mut().expect("cur is some");
                    cur.push_str(&sep);
                    cur.push_str(rest);
                    sep = ", ".to_string();
                }
                None => {
                    if let Some(cur) = cur.take() {
                        findings.push(cur);
                    }
                    prev = line.clone();
                }
            }
        } else {
            prev = line.clone();
        }
    }
    if let Some(cur) = cur.take() {
        findings.push(cur);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn green_log() -> &'static str {
        "[  12s] some build output\n[  98s] 2 packages and 0 specfiles checked; 0 errors, 1 warnings.\n[  99s] foo.x86_64: W: spurious-executable-perm /usr/bin/foo\n[ 100s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n"
    }

    #[test]
    fn green_log_with_rpmlint_warnings_stays_green() {
        let summary = summarize_build_log(Some(green_log()), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Green);
        assert_eq!(
            summary.verdict_line.as_deref(),
            Some("buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026")
        );
        assert_eq!(
            summary.rpmlint_summary.as_deref(),
            Some("2 packages and 0 specfiles checked; 0 errors, 1 warnings.")
        );
        assert_eq!(
            summary.rpmlint_warnings,
            vec!["foo.x86_64: W: spurious-executable-perm /usr/bin/foo"]
        );
        assert!(summary.rpmlint_errors.is_empty());
        assert!(summary.post_build.is_empty());
        assert!(!summary.user_group.checked);
        assert_eq!(
            summary.user_group.reason.as_deref(),
            Some("no built RPMs to query")
        );
        assert!(summary.notes.is_empty());
    }

    #[test]
    fn rpmlint_errors_are_findings_never_red() {
        let log = "[  10s] foo.x86_64: E: bad-error /usr/bin/foo\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Green);
        assert_eq!(
            summary.rpmlint_errors,
            vec!["foo.x86_64: E: bad-error /usr/bin/foo"]
        );
    }

    #[test]
    fn failed_build_line_is_red() {
        let log = "[  10s] error: Bad exit status from /var/tmp/rpm-tmp.abc\n[  11s] buildhost failed \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
        assert_eq!(
            summary.verdict_line.as_deref(),
            Some("buildhost failed \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026")
        );
    }

    #[test]
    fn badness_abort_flips_a_green_build() {
        let log = "[  10s] 2 errors, 0 warnings, badness 1234 exceeds threshold, aborting\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
        assert_eq!(
            summary.badness_abort.as_deref(),
            Some("2 errors, 0 warnings, badness 1234 exceeds threshold, aborting")
        );
        assert_eq!(
            summary.rpmlint_summary.as_deref(),
            Some("2 errors, 0 warnings, badness 1234 exceeds threshold, aborting")
        );
    }

    #[test]
    fn badness_abort_flips_a_log_with_no_verdict_line() {
        let log = "[  10s] 2 errors, 0 warnings, badness 1234 exceeds threshold, aborting\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
    }

    #[test]
    fn badness_summary_requires_the_comma_between_the_groups() {
        // The script's grammar is `[0-9]+ errors?, [0-9]+
        // warnings?.*badness`: a line without the comma after the
        // error count is not an rpmlint summary.
        assert!(has_badness_summary("2 errors, 3 warnings badness"));
        assert!(has_badness_summary("1 error, 1 warning, badness 10"));
        assert!(!has_badness_summary("2 errors 3 warnings badness"));
        assert!(!has_badness_summary("1 error 1 warning badness"));
        // A comma elsewhere does not count: it must sit between
        // the error count and the warning count.
        assert!(!has_badness_summary("2 errors 3 warnings, badness"));
        assert!(!has_badness_summary("foo, 2 errors 3 warnings badness"));
        // The separator must be exactly `", "`: no space before
        // the comma, no missing space, nothing between the comma
        // and the warning count.
        assert!(!has_badness_summary("2 errors,3 warnings badness"));
        assert!(!has_badness_summary("2 errors , 3 warnings badness"));
        assert!(!has_badness_summary("2 errors, junk 3 warnings badness"));
        // `badness` is a substring match, as in the script: it
        // need not be a bare token.
        assert!(has_badness_summary("2 errors, 3 warnings badnesses"));
        assert!(has_badness_summary("2 errors, 3 warnings xbadness"));
        // The summary may sit after leading tokens: the scan
        // checks every token position, not only the first.
        assert!(has_badness_summary("foo 2 errors, 3 warnings badness"));
        assert!(has_badness_summary("foo bar 2 errors, 3 warnings badness"));
        // A truncated summary is not a summary: the warning
        // group must be present in full.
        assert!(!has_badness_summary("2 errors, 3"));
        assert!(!has_badness_summary("foo 2 errors, 3"));
        assert!(!has_badness_summary("2 errors,"));
    }

    #[test]
    fn rpmlint_summary_needs_both_the_count_and_the_checked_tail() {
        assert!(is_rpmlint_summary(
            "2 packages and 0 specfiles checked; 0 errors, 1 warnings."
        ));
        // A digit count without the `checked;` tail, and the
        // tail without a digit count, are not summaries.
        assert!(!is_rpmlint_summary("2 packages and 0 specfiles"));
        assert!(!is_rpmlint_summary(
            "packages and x specfiles checked; 0 errors"
        ));
        assert!(!is_rpmlint_summary("packages and specfiles"));
    }

    #[test]
    fn rpm_build_errors_line_is_listed_not_red() {
        let log = "RPM build errors:\n[  10s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Green);
        assert_eq!(summary.rpm_errors.as_deref(), Some("RPM build errors:"));
    }

    #[test]
    fn unowned_directories_join_onto_one_finding() {
        let log = "[  10s] /usr/lib/build/checks/check_files foo:\n[  11s] directories not owned by a package:\n[  12s]  - /usr/share/foo\n[  13s]  - /usr/share/foo/bar\n[  14s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
        assert_eq!(
            summary.post_build,
            vec!["directories not owned by a package: /usr/share/foo, /usr/share/foo/bar"]
        );
    }

    #[test]
    fn post_build_findings_each_flip_a_green_build() {
        let cases = [
            "libfoo is not allowed as Requires.",
            "ERROR: chkstat --level secure modified package foo",
            "install script of foo-1.0-1.x86_64 failed",
            "package foo modifies filelist!",
            "failed to install rpms, aborting build",
        ];
        for case in cases {
            let log = format!(
                "[  10s] {case}\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n"
            );
            let summary = summarize_build_log(Some(&log), false);
            assert_eq!(summary.verdict, BuildLogVerdict::Failed, "{case}");
            assert_eq!(summary.post_build, vec![case.to_string()], "{case}");
        }
    }

    #[test]
    fn install_script_named_failed_is_not_a_finding() {
        let log = "[  10s] install script of failed\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Green);
        assert!(summary.post_build.is_empty());
    }

    #[test]
    fn unversioned_self_provide_names_the_previous_line() {
        let log = "[  10s] foo\n[  11s] has an unversioned self-provide\n[  12s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
        assert_eq!(
            summary.post_build,
            vec!["foo has an unversioned self-provide"]
        );
    }

    #[test]
    fn unversioned_self_provide_as_first_line_keeps_the_leading_space() {
        let log = "[  10s] has an unversioned self-provide\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
        assert_eq!(summary.post_build, vec![" has an unversioned self-provide"]);
    }

    #[test]
    fn post_build_findings_do_not_flip_a_log_with_no_verdict_line() {
        let log = "[  10s] libfoo is not allowed as Requires.\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::NoVerdict);
        assert_eq!(
            summary.post_build,
            vec!["libfoo is not allowed as Requires."]
        );
        assert_eq!(
            summary.notes,
            vec!["build never concluded (still running, or killed)"]
        );
    }

    #[test]
    fn log_with_no_conclusion_is_no_verdict() {
        let log = "[  10s] checking for unpackaged files...\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::NoVerdict);
        assert!(summary.verdict_line.is_none());
        assert_eq!(
            summary.notes,
            vec!["build never concluded (still running, or killed)"]
        );
    }

    #[test]
    fn no_log_is_no_log() {
        let summary = summarize_build_log(None, false);
        assert_eq!(summary.verdict, BuildLogVerdict::NoLog);
        assert_eq!(summary.notes, vec!["no log"]);
    }

    #[test]
    fn truncated_log_notes_the_window() {
        let summary = summarize_build_log(Some(green_log()), true);
        assert_eq!(summary.verdict, BuildLogVerdict::Green);
        assert_eq!(
            summary.notes,
            vec!["log truncated to the last 4 MiB; earlier rpmlint lines may be missing"]
        );
    }

    #[test]
    fn last_verdict_line_wins() {
        let log = "[  10s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n[  11s] buildhost failed \"build foo.spec\" at Thu Nov 30 12:01:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
        assert_eq!(
            summary.verdict_line.as_deref(),
            Some("buildhost failed \"build foo.spec\" at Thu Nov 30 12:01:00 UTC 2026")
        );
    }

    #[test]
    fn carriage_returns_do_not_change_the_summary() {
        let lf = "[  10s] foo.x86_64: W: spurious-executable-perm /usr/bin/foo\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let crlf = "[  10s] foo.x86_64: W: spurious-executable-perm /usr/bin/foo\r\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\r\n";
        assert_eq!(
            summarize_build_log(Some(lf), false),
            summarize_build_log(Some(crlf), false)
        );
    }

    #[test]
    fn nul_bytes_in_a_line_do_not_break_the_verdict() {
        let log = "[  10s] foo\0bar\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Green);
    }

    #[test]
    fn timestamped_rpm_build_errors_line_is_listed_not_red() {
        let log = "[  10s] RPM build errors:\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Green);
        assert_eq!(summary.rpm_errors.as_deref(), Some("RPM build errors:"));
    }

    #[test]
    fn unowned_directories_continuation_needs_leading_spaces() {
        // A space-indented ` - ` line joins onto the finding; a
        // bare `- ` line flushes it instead of joining.
        let log = "[  10s] directories not owned by a package:\n[  11s]  - /usr/share/indented\n[  12s] - /usr/share/bare\n[  13s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
        assert_eq!(
            summary.post_build,
            vec!["directories not owned by a package: /usr/share/indented"]
        );
        // A tab-indented line is not a continuation either: it
        // flushes the finding without joining. Neither is a
        // space-then-tab line: awk `^ +- ` allows spaces only.
        let tabbed = "[  10s] directories not owned by a package:\n[  11s] \t- /usr/share/tabbed\n[  12s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(tabbed), false);
        assert_eq!(
            summary.post_build,
            vec!["directories not owned by a package:"]
        );
        // A space-then-tab line is not a continuation either.
        let mixed = "[  10s] directories not owned by a package:\n[  11s] \t- /usr/share/mixed\n[  12s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(mixed), false);
        assert_eq!(
            summary.post_build,
            vec!["directories not owned by a package:"]
        );
    }

    #[test]
    fn rpmlint_lines_deduplicate_and_sort() {
        let log = "[  10s] foo.x86_64: W: second-warning /usr/bin/foo\n[  11s] foo.x86_64: W: first-warning /usr/bin/foo\n[  12s] foo.x86_64: W: first-warning /usr/bin/foo\n[  13s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n";
        let summary = summarize_build_log(Some(log), false);
        assert_eq!(
            summary.rpmlint_warnings,
            vec![
                "foo.x86_64: W: first-warning /usr/bin/foo",
                "foo.x86_64: W: second-warning /usr/bin/foo",
            ]
        );
    }
}
