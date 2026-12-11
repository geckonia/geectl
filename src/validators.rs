//! Source-vs-base validators: checks that compare a new file set
//! against a base file set, one finding per problem, each with a
//! severity. The precommit gate and the SR filing check both run
//! the registry, so a check written once is enforced at commit
//! time and at filing time alike.
//!
//! A new validator is one implementation of [`SourceValidator`]
//! plus one registration line in [`ValidatorRegistry::new`]: no
//! new plumbing, no new call sites. The changelog target-relative
//! validation is the next adopter: it fits the trait as a
//! validator over the new and base `.changes` files, returning
//! one error finding per rule breach.

use serde::Serialize;

/// The severity of one validator finding: a warning is reported
/// and the run proceeds; an error refuses the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Error,
}

impl Severity {
    /// The severity spelling: `warning`, `error`.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

/// One problem a validator found: its severity, the rule that
/// fired, and the human-readable message. The rule names the
/// check, like `copyright-holder-removed`, so the message stays
/// the evidence and the rule stays the handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub rule: &'static str,
    pub message: String,
}

impl Finding {
    /// A warning finding: reported, and the run proceeds.
    pub fn warning(rule: &'static str, message: String) -> Self {
        Finding {
            severity: Severity::Warning,
            rule,
            message,
        }
    }

    /// An error finding: refuses the run.
    pub fn error(rule: &'static str, message: String) -> Self {
        Finding {
            severity: Severity::Error,
            rule,
            message,
        }
    }

    /// The one-line rendering: `severity: rule: message`.
    pub fn render(&self) -> String {
        format!(
            "{}: {}: {}",
            self.severity.as_str(),
            self.rule,
            self.message
        )
    }
}

/// A check over a new file set against a base file set: the files
/// are `(name, raw content)` pairs, the base is `None` for a
/// first submission — no base to compare against. A validator
/// reads only the files it cares about and returns one finding
/// per problem, each with its severity.
/// A validator is shared between the precommit gate and the SR
/// filing check, and the gate runs across threads: it must be safe
/// to share, so the trait carries `Send` + `Sync`. A validator
/// holds no mutable state — it reads the files it is given and
/// returns findings — so the bound costs nothing.
pub trait SourceValidator: Send + Sync {
    /// The validator's name, for the debug channel.
    fn name(&self) -> &'static str;

    /// Validate the new files against the base files.
    fn validate(
        &self,
        new_files: &[(String, String)],
        base_files: Option<&[(String, String)]>,
    ) -> Vec<Finding>;
}

/// The validators the precommit gate and the SR filing check run:
/// every registered validator, in registration order, over the
/// same new and base file sets. Adding a validator is one
/// implementation plus one line in [`ValidatorRegistry::new`].
pub struct ValidatorRegistry {
    validators: Vec<&'static dyn SourceValidator>,
}

impl ValidatorRegistry {
    /// The registry with the built-in validators.
    pub fn new() -> Self {
        ValidatorRegistry {
            validators: vec![&CopyrightHolderValidator],
        }
    }

    /// Register one more validator, run after the built-ins.
    pub fn register(&mut self, validator: &'static dyn SourceValidator) {
        self.validators.push(validator);
    }

    /// Run every registered validator over the new and base file
    /// sets, in registration order, and collect the findings.
    pub fn run(
        &self,
        new_files: &[(String, String)],
        base_files: Option<&[(String, String)]>,
    ) -> Vec<Finding> {
        self.validators
            .iter()
            .flat_map(|validator| validator.validate(new_files, base_files))
            .collect()
    }
}

impl Default for ValidatorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Split findings by severity: the error findings, and the
/// warning findings. The call site refuses on the errors and
/// records the warnings — the split is shared so a new call site
/// cannot silently drop one side. Each side renders with
/// [`Finding::render`].
pub fn partition_findings(findings: Vec<Finding>) -> (Vec<Finding>, Vec<Finding>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    for finding in findings {
        match finding.severity {
            Severity::Error => errors.push(finding),
            Severity::Warning => warnings.push(finding),
        }
    }
    (errors, warnings)
}

/// Warn when a spec drops a third-party `# Copyright` holder of
/// its base revision: the first validator on the registry. Hand
/// edits and template refreshes drop such lines, and nothing
/// reported it — a dropped holder is a warning, never a refusal:
/// the header template regenerates SUSE/Novell lines, so those
/// are excluded, and the comparison is by name only, so a year
/// bump or an added e-mail stays quiet.
pub struct CopyrightHolderValidator;

impl SourceValidator for CopyrightHolderValidator {
    fn name(&self) -> &'static str {
        "copyright-holder"
    }

    fn validate(
        &self,
        new_files: &[(String, String)],
        base_files: Option<&[(String, String)]>,
    ) -> Vec<Finding> {
        let Some(base_files) = base_files else {
            return Vec::new();
        };
        let base = holders_in(base_files);
        if base.is_empty() {
            return Vec::new();
        }
        let kept = holders_in(new_files);
        base.into_iter()
            .filter(|holder| !kept.iter().any(|kept| kept.comparable == holder.comparable))
            .map(|holder| {
                Finding::warning(
                    "copyright-holder-removed",
                    format!(
                        "{}: base copyright holder {:?} has no line in the new spec",
                        holder.file, holder.line
                    ),
                )
            })
            .collect()
    }
}

/// One `# Copyright` holder line of a spec file: the comparable
/// name, the original line, and the file it came from.
struct Holder {
    comparable: String,
    line: String,
    file: String,
}

/// The third-party `# Copyright` holders of the `.spec` files:
/// one per holder line, deduplicated by comparable name, in file
/// order. SUSE/Novell lines are excluded — the header template
/// regenerates them — and lines with no comparable name (a bare
/// year, an empty holder) are skipped.
fn holders_in(files: &[(String, String)]) -> Vec<Holder> {
    let mut holders: Vec<Holder> = Vec::new();
    for (name, content) in files {
        if !name.ends_with(".spec") {
            continue;
        }
        for line in content.lines() {
            let Some(holder_text) = copyright_holder_text(line) else {
                continue;
            };
            let comparable = comparable_holder(holder_text);
            if comparable.is_empty() || is_suse_holder(&comparable) {
                continue;
            }
            if holders.iter().any(|kept| kept.comparable == comparable) {
                continue;
            }
            holders.push(Holder {
                comparable,
                line: line.trim().to_string(),
                file: name.clone(),
            });
        }
    }
    holders
}

/// The holder text of a `# Copyright` line: the text after
/// `# Copyright`, or `None` when the line is not one. The match
/// is case-insensitive, and the text after `Copyright` must be
/// blank or whitespace — `Copyrighted` is not a holder line.
fn copyright_holder_text(line: &str) -> Option<&str> {
    let stripped = line.trim_start().strip_prefix('#')?.trim_start();
    let head = stripped.get(..9)?;
    if !head.eq_ignore_ascii_case("Copyright") {
        return None;
    }
    let rest = &stripped[9..];
    if !rest.is_empty() && !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    Some(rest.trim())
}

/// Fold the accented Latin letters of a holder name to their
/// ASCII base: `Sarl` and `SARL` name the same holder, and a
/// respelling that only drops an accent stays quiet. The map
/// covers the Latin-1 Supplement and Latin Extended-A letters
/// holder names use; anything else rides through unchanged.
fn fold_diacritics(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => folded.push('a'),
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => folded.push('c'),
            'ď' | 'đ' | 'ð' => folded.push('d'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => folded.push('e'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => folded.push('g'),
            'ĥ' | 'ħ' => folded.push('h'),
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => folded.push('i'),
            'ĵ' => folded.push('j'),
            'ķ' => folded.push('k'),
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => folded.push('l'),
            'ñ' | 'ń' | 'ņ' | 'ň' => folded.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => folded.push('o'),
            'ŕ' | 'ŗ' | 'ř' => folded.push('r'),
            'ś' | 'ŝ' | 'ş' | 'š' => folded.push('s'),
            'ţ' | 'ť' | 'ŧ' => folded.push('t'),
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => folded.push('u'),
            'ý' | 'ÿ' | 'ŷ' => folded.push('y'),
            'ź' | 'ż' | 'ž' => folded.push('z'),
            'æ' => folded.push_str("ae"),
            'œ' => folded.push_str("oe"),
            'ß' => folded.push_str("ss"),
            'þ' => folded.push_str("th"),
            other => folded.push(other),
        }
    }
    folded
}

/// The comparable name of a `# Copyright` holder text: the holder
/// with the year, `(c)`, e-mail addresses, a trailing `and
/// contributors`, and punctuation removed, lowercased, with
/// whitespace collapsed. Two lines name the same holder when
/// their comparable names match, so a year bump or an added
/// e-mail stays quiet.
fn comparable_holder(text: &str) -> String {
    let folded = fold_diacritics(&text.to_lowercase());
    let mut tokens: Vec<String> = Vec::new();
    for token in folded.split_whitespace() {
        let stripped = token.trim_matches(|c: char| !c.is_alphanumeric());
        if stripped.is_empty() {
            continue;
        }
        if is_year_token(stripped) || stripped.eq_ignore_ascii_case("c") {
            continue;
        }
        if stripped.contains('@') {
            continue;
        }
        tokens.push(stripped.to_string());
    }
    // A trailing `and contributors` names no holder.
    if tokens.len() >= 2
        && tokens[tokens.len() - 2] == "and"
        && tokens[tokens.len() - 1] == "contributors"
    {
        tokens.truncate(tokens.len() - 2);
    }
    let joined = tokens.join(" ");
    // Punctuation is not part of a name: a hyphen, comma, or
    // period separates tokens instead of joining them, so a
    // respelling that only moves punctuation compares equal.
    let mut comparable = String::with_capacity(joined.len());
    for c in joined.chars() {
        if c.is_alphanumeric() || c == ' ' {
            comparable.push(c);
        } else {
            comparable.push(' ');
        }
    }
    comparable.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether a token is a year or a year range: `2024`, `2024/25`,
/// `2024-2025`. A year is four digits; a range joins two with a
/// slash or a dash, the second either a full year or two digits.
fn is_year_token(token: &str) -> bool {
    let is_year = |part: &str| part.len() == 4 && part.bytes().all(|b| b.is_ascii_digit());
    let is_short_year = |part: &str| part.len() == 2 && part.bytes().all(|b| b.is_ascii_digit());
    if is_year(token) {
        return true;
    }
    for sep in ['/', '-'] {
        if let Some((first, second)) = token.split_once(sep) {
            if is_year(first) && (is_year(second) || is_short_year(second)) {
                return true;
            }
        }
    }
    false
}

/// Whether a comparable holder name is a SUSE/Novell line: any
/// token containing `suse` or `novell`. The header template
/// regenerates those lines, so dropping one is not a dropped
/// third-party holder.
fn is_suse_holder(comparable: &str) -> bool {
    comparable
        .split_whitespace()
        .any(|token| token.contains("suse") || token.contains("novell"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A spec file carrying the given `# Copyright` lines, plus
    /// the header prose that must not read as a holder.
    fn spec_with(lines: &[&str]) -> (String, String) {
        let mut spec = String::from(
            "#\n# spec file for Foobar\n#\n# All modifications and additions to the file contributed by third parties remain the property of their copyright owners.\n#\n",
        );
        for line in lines {
            spec.push_str(line);
            spec.push('\n');
        }
        spec.push_str("Name: foo\nVersion: 1.0\n");
        ("foo.spec".to_string(), spec)
    }

    /// The base and new file sets for one holder line each.
    #[allow(clippy::type_complexity)]
    fn pair(base: &str, new: &str) -> (Vec<(String, String)>, Vec<(String, String)>) {
        (vec![spec_with(&[base])], vec![spec_with(&[new])])
    }

    #[test]
    fn registry_runs_validators_in_registration_order() {
        // A validator that always errors, registered after the
        // built-in copyright validator: the run collects both,
        // built-in first.
        struct ErrorValidator;
        impl SourceValidator for ErrorValidator {
            fn name(&self) -> &'static str {
                "fake-error"
            }

            fn validate(
                &self,
                _new_files: &[(String, String)],
                _base_files: Option<&[(String, String)]>,
            ) -> Vec<Finding> {
                vec![Finding::error("fake-rule", "fake problem".to_string())]
            }
        }
        static ERROR_VALIDATOR: ErrorValidator = ErrorValidator;
        let (base, new) = pair(
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann",
            "Name: foo",
        );
        let mut registry = ValidatorRegistry::new();
        registry.register(&ERROR_VALIDATOR);
        let findings = registry.run(&new, Some(&base));
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule, "copyright-holder-removed");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[1].rule, "fake-rule");
        assert_eq!(findings[1].severity, Severity::Error);
    }

    #[test]
    fn finding_renders_as_severity_rule_message() {
        let finding = Finding::warning("copyright-holder-removed", "dropped".to_string());
        assert_eq!(
            finding.render(),
            "warning: copyright-holder-removed: dropped"
        );
    }

    #[test]
    fn copyright_holder_removed_warns() {
        // gcompris-qt sr#1269138, from the issue: the base
        // carries the Ioda-Net holder, the new spec drops it.
        let (base, new) = pair(
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann",
            "# Copyright (c) 2016 SUSE LLC",
        );
        let findings = CopyrightHolderValidator.validate(&new, Some(&base));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].rule, "copyright-holder-removed");
        assert!(
            findings[0].message.contains("Ioda-Net"),
            "finding names the dropped holder: {}",
            findings[0].message
        );
        assert!(
            findings[0].message.contains("foo.spec"),
            "finding names the spec file: {}",
            findings[0].message
        );
    }

    #[test]
    fn copyright_holder_kept_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann",
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_year_bump_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann",
            "# Copyright (c) 2025 Ioda-Net Sàrl … Bruno Friedmann",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_year_range_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024/25 Jane Doe",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_added_email_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann",
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann <bruno@ioda-net.ch>",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_trailing_comma_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024 Jane Doe,",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_and_contributors_is_quiet() {
        let (base, new) = pair(
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024 Jane Doe and contributors",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_respelled_is_quiet() {
        // Only punctuation and case move: the same holder.
        let (base, new) = pair(
            "# Copyright (c) 2024 Ioda-Net Sàrl",
            "# Copyright (c) 2024 IODA NET SARL",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_suse_line_is_excluded() {
        // A dropped SUSE line is the template regenerating, not a
        // dropped third-party holder.
        let (base, new) = pair(
            "# Copyright (c) 2024 SUSE LLC",
            "# Copyright (c) 2024 Jane Doe",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_novell_line_is_excluded() {
        let (base, new) = pair(
            "# Copyright (c) 2010 Novell, Inc.",
            "# Copyright (c) 2024 Jane Doe",
        );
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_no_base_is_quiet() {
        let new = vec![spec_with(&["# Copyright (c) 2024 Jane Doe"])];
        assert!(CopyrightHolderValidator.validate(&new, None).is_empty());
    }

    #[test]
    fn copyright_holder_no_spec_files_is_quiet() {
        let base = vec![(
            "foo.changes".to_string(),
            "# Copyright (c) 2024 Jane Doe".to_string(),
        )];
        let new = vec![("foo.changes".to_string(), "nothing".to_string())];
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_new_holder_is_not_a_drop() {
        // A holder added in the new spec warns nothing: only
        // drops are findings.
        let base = vec![spec_with(&["# Copyright (c) 2024 Jane Doe"])];
        let new = vec![spec_with(&[
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024 John Smith",
        ])];
        assert!(CopyrightHolderValidator
            .validate(&new, Some(&base))
            .is_empty());
    }

    #[test]
    fn copyright_holder_multiple_drops_warn_once_each() {
        let base = vec![spec_with(&[
            "# Copyright (c) 2024 Jane Doe",
            "# Copyright (c) 2024 John Smith",
            "# Copyright (c) 2024 SUSE LLC",
        ])];
        let new = vec![spec_with(&["# Copyright (c) 2024 Jane Doe"])];
        let findings = CopyrightHolderValidator.validate(&new, Some(&base));
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("John Smith"));
    }
}
