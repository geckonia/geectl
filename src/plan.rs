//! One plan module: the shared plan-text helpers every leaf and CLI
//! result line reuses, so the next option added to one copy reaches
//! the others — exactly how S19 happened (delete-package's suffix
//! was updated, the others were not). The suffix encoders live with
//! their options structs in `obs`; the CLI reuses them for result
//! lines instead of keeping its own copies.

use serde_json::{json, Value};

use crate::debug::{strip_terminal_controls_marked, Debug};
use crate::obs::types::{DevelGuardBypass, DryRun};

/// The mutation result: the payload with `dry_run` (and the plan,
/// when one was recorded) plus the text rendering — header, the
/// `dry_run:` line, the result line, then the plan lines in order.
pub(crate) fn mutation_result(
    mut payload: Value,
    header: String,
    result_line: String,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> (Value, String) {
    payload["dry_run"] = json!(dry_run);
    let mut lines = vec![header, format!("dry_run: {dry_run}"), result_line];
    if let Some(plan) = plan {
        payload["plan"] = json!(plan);
        lines.extend(plan);
    }
    (payload, lines.join("\n"))
}

/// Add the dry-run `plan` to a mutation payload from the lines
/// recorded on the dry-run mode.
pub(crate) fn add_plan(payload: &mut Value, dry_run: &DryRun) {
    add_plan_lines(payload, dry_run, &dry_run.plan());
}

/// Add the dry-run `plan` to a mutation payload from explicit
/// lines, like [`add_plan`] but for a plan recorded on another
/// dry-run mode — the library's merge-time cleanup records its
/// lines on its own mode, and the CLI renders them into the
/// cleanup payload from the outcome.
pub(crate) fn add_plan_lines(payload: &mut Value, dry_run: &DryRun, plan: &[String]) {
    if dry_run.enabled() {
        if let Value::Object(map) = payload {
            map.insert(
                "plan".to_string(),
                Value::Array(
                    plan.iter()
                        .map(|line| Value::String(line.clone()))
                        .collect(),
                ),
            );
        }
    }
}

/// The dry-run result line when the plan is a pure skip: the plan's
/// skip line, reworded as the result line, so the headline never
/// asserts a write the plan just said would be skipped. A plan that
/// also carries a would-do line is a write that happens (in part),
/// so it keeps the would-do result line — only a plan with no
/// would-do line is a pure skip. The plan is the operation's own
/// lines: a command that records two sub-operations into one
/// shared plan passes only the slice the result line's operation
/// recorded, so a would-do line about the other sub-operation
/// does not veto this operation's skip.
pub(crate) fn dry_run_skip_result_line(plan: &Option<Vec<String>>) -> Option<String> {
    let plan = plan.as_ref()?;
    if plan.iter().any(|line| line.contains("would: ")) {
        return None;
    }
    let skipped = plan.iter().find(|line| line.contains("would skip: "))?;
    let skipped = skipped.strip_prefix("[dry-run] ").unwrap_or(skipped);
    Some(format!("dry-run: {skipped}"))
}

/// Whether a dry-run plan carries a would-do line: the operation
/// would change something, as opposed to a pure skip. Only for
/// single-operation plans, where the plan holds exactly one line
/// — either the skip or the would-do — so the would-do line is
/// the operation's own.
pub(crate) fn dry_run_would_change(plan: &Option<Vec<String>>) -> bool {
    plan.as_ref()
        .is_some_and(|plan| plan.iter().any(|line| line.contains("would: ")))
}

/// The dry-run mode for a mutation: live only when `--live` was
/// passed. Dry-run is the default for mutations; live mode must be
/// asked for explicitly. The debug sink is attached so the DryRun-guard
/// decision line reaches the `--debug` channel.
pub(crate) fn dry_run_for(live: bool, debug: &Debug) -> DryRun {
    DryRun::new(!live).with_debug(debug.clone())
}

/// Truncate free text for a one-line plan: strip terminal controls
/// (visibly marked, like `render_whoami`) and flatten newlines —
/// and the Unicode line/paragraph separators — to a single line
/// first — a multi-line value must not split one plan entry into
/// fake lines — then take the first 80 characters, with an
/// ellipsis when more follows. The plan is one line, and the full
/// value rides the payload.
pub(crate) fn truncate_plan_text(text: &str) -> String {
    const PLAN_TEXT_LEN: usize = 80;
    let one_line =
        strip_terminal_controls_marked(text).replace(['\n', '\u{2028}', '\u{2029}'], " ");
    let shown: String = one_line.chars().take(PLAN_TEXT_LEN).collect();
    let more = if one_line.chars().count() > PLAN_TEXT_LEN {
        "…"
    } else {
        ""
    };
    format!("{shown}{more}")
}

/// The plan part naming a force confirmation: empty without
/// force, so a plan that needs no confirmation reads exactly as
/// before.
pub(crate) fn force_suffix(force: bool) -> &'static str {
    if force {
        " (force)"
    } else {
        ""
    }
}

/// The plan suffix naming a devel-guard bypass: ` (bypass-devel-guard)`
/// when the bypass is set, empty otherwise. Appended to a plan line
/// after any option suffix, so a dry-run plan reads whether the write
/// bypasses the opt-in devel-project guard — the delete-package
/// spelling, shared by every leaf that takes a bypass.
pub(crate) fn plan_bypass_suffix(bypass: DevelGuardBypass) -> String {
    if bypass.bypasses() {
        " (bypass-devel-guard)".to_string()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_result_carries_dry_run_and_plan_in_order() {
        let payload = json!({ "owner": "pool", "repo": "systemd" });
        let (payload, text) = mutation_result(
            payload,
            "owner: pool repo: systemd".to_string(),
            "dry-run: would delete repository pool/systemd".to_string(),
            true,
            Some(vec!["delete repository pool/systemd".to_string()]),
        );
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "delete repository pool/systemd");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "owner: pool repo: systemd");
        assert_eq!(lines[1], "dry_run: true");
        assert!(lines[2].starts_with("dry-run: would delete"));
        assert_eq!(lines[3], "delete repository pool/systemd");
    }

    #[test]
    fn add_plan_inserts_recorded_lines_in_dry_run_only() {
        let dry_run = DryRun::new(true);
        dry_run.allow("file delete request for test:delete-me");
        let mut payload = json!({ "dry_run": true });
        add_plan(&mut payload, &dry_run);
        let plan = payload["plan"].as_array().expect("plan is present");
        assert_eq!(plan.len(), 1);
        assert!(plan[0].as_str().unwrap().contains("file delete request"));

        // A live run's plan is empty by construction, so the field is
        // omitted there.
        let live = DryRun::new(false);
        let mut payload = json!({ "dry_run": false });
        add_plan(&mut payload, &live);
        assert!(payload.get("plan").is_none());
    }

    #[test]
    fn plan_bypass_suffix_names_the_bypass_only_when_set() {
        assert_eq!(
            plan_bypass_suffix(DevelGuardBypass::Bypass),
            " (bypass-devel-guard)"
        );
        assert_eq!(plan_bypass_suffix(DevelGuardBypass::Enforce), String::new());
    }

    #[test]
    fn force_suffix_names_force_only_when_set() {
        assert_eq!(force_suffix(true), " (force)");
        assert_eq!(force_suffix(false), "");
    }

    #[test]
    fn truncate_plan_text_keeps_short_text_and_truncates_long_text() {
        assert_eq!(truncate_plan_text("short"), "short");
        let long = "x".repeat(81);
        assert_eq!(truncate_plan_text(&long), format!("{}…", "x".repeat(80)));
    }

    #[test]
    fn truncate_plan_text_flattens_to_one_line_before_truncating() {
        // A newline in free text must not split one plan entry into
        // fake lines: it flattens to a space before truncating.
        assert_eq!(truncate_plan_text("first\nsecond"), "first second");
        // The Unicode line/paragraph separators flatten the same way.
        assert_eq!(truncate_plan_text("a\u{2028}b\u{2029}c"), "a b c");
        // Terminal controls are stripped (visibly marked, like
        // `render_whoami`): one marker per removed run.
        assert_eq!(truncate_plan_text("a\x1bb"), "a…b");
        // Truncation counts the flattened line, not the raw text.
        let long = format!("{}\nyyyy", "x".repeat(79));
        assert_eq!(truncate_plan_text(&long), format!("{} …", "x".repeat(79)));
    }

    #[test]
    fn dry_run_skip_result_line_names_the_pure_skip() {
        let plan = Some(vec![
            "[dry-run] would skip: project meta of home:alice already matches".to_string(),
        ]);
        assert_eq!(
            dry_run_skip_result_line(&plan).as_deref(),
            Some("dry-run: would skip: project meta of home:alice already matches")
        );
        // A would-do plan is a write, not a skip.
        let plan = Some(vec![
            "[dry-run] would: set project meta of home:alice".to_string()
        ]);
        assert_eq!(dry_run_skip_result_line(&plan), None);
        // A mixed plan still writes, so it keeps the would-do line.
        let plan = Some(vec![
            "[dry-run] would skip: maintainer role for person alice already present on project home:alice"
                .to_string(),
            "[dry-run] would: set project meta of home:alice".to_string(),
        ]);
        assert_eq!(dry_run_skip_result_line(&plan), None);
        assert_eq!(dry_run_skip_result_line(&None), None);
    }

    #[test]
    fn dry_run_skip_result_line_reads_only_the_scoped_plan() {
        // A would-do line about another sub-operation must not veto
        // the skip: the caller passes only the meta operation's own
        // lines, so the headline names the meta skip even though
        // the full command plan also grants a role.
        let meta_plan = Some(vec![
            "[dry-run] would skip: project meta of home:alice already matches".to_string(),
        ]);
        assert_eq!(
            dry_run_skip_result_line(&meta_plan).as_deref(),
            Some("dry-run: would skip: project meta of home:alice already matches")
        );
    }

    #[test]
    fn dry_run_would_change_names_the_would_do_line() {
        let would_do = Some(vec![
            "[dry-run] would: disable repository standard for package home:alice/vim".to_string(),
        ]);
        assert!(dry_run_would_change(&would_do));
        let skip = Some(vec![
            "[dry-run] would skip: repository standard already disabled for package home:alice/vim"
                .to_string(),
        ]);
        assert!(!dry_run_would_change(&skip));
        assert!(!dry_run_would_change(&None));
    }
}
